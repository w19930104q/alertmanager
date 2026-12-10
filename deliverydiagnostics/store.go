// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package deliverydiagnostics stores bounded in-memory notification delivery
// diagnostics for configured receivers.
package deliverydiagnostics

import (
	"context"
	"errors"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unsafe"
)

const maxErrorSummaryLength = 1024

// Snapshot contains the delivery diagnostics for one receiver.
type Snapshot struct {
	ReceiverName     string
	SuccessCount     uint64
	FailureCount     uint64
	LastSuccessAt    time.Time
	LastFailureAt    time.Time
	LastErrorSummary string
	LastErrorAt      time.Time
}

// Page contains a sorted page of receiver diagnostics.
type Page struct {
	Items      []Snapshot
	NextCursor string
}

// Store keeps the most recent delivery result for every configured receiver.
type Store struct {
	mtx       sync.RWMutex
	now       func() time.Time
	entries   map[string]*entry
	secrets   map[string]struct{}
	sanitizer *sanitizer
}

type entry struct {
	receiverName     string
	successCount     uint64
	failureCount     uint64
	lastSuccessAt    time.Time
	lastFailureAt    time.Time
	lastErrorSummary string
	lastErrorAt      time.Time
}

// NewStore returns a ready-to-use delivery diagnostics store.
func NewStore() *Store {
	return &Store{
		now:       time.Now,
		entries:   make(map[string]*entry),
		secrets:   make(map[string]struct{}),
		sanitizer: newSanitizer(nil),
	}
}

// AddConfigSecrets registers literal secret values found in a configuration.
// Only values from fields or map keys whose name indicates they contain
// secrets are included; reflection is allocation-light and runs only during
// configuration reloads.
func (s *Store) AddConfigSecrets(value any) {
	secrets := collectSecrets(reflect.ValueOf(value))

	s.mtx.Lock()
	defer s.mtx.Unlock()

	changed := false
	for _, secret := range secrets {
		if _, ok := s.secrets[secret]; ok {
			continue
		}
		s.secrets[secret] = struct{}{}
		changed = true
	}
	if !changed {
		return
	}

	values := make([]string, 0, len(s.secrets))
	for value := range s.secrets {
		values = append(values, value)
	}
	s.sanitizer = newSanitizer(values)
}

// SetReceivers resets the set of tracked receivers while preserving counters
// for receivers that remain configured after a reload.
func (s *Store) SetReceivers(names []string) {
	s.mtx.Lock()
	defer s.mtx.Unlock()

	next := make(map[string]*entry, len(names))
	for _, name := range names {
		if existing := s.entries[name]; existing != nil {
			next[name] = existing
			continue
		}
		next[name] = &entry{receiverName: name}
	}
	s.entries = next
}

// RecordSuccess records a successful receiver notification.
func (s *Store) RecordSuccess(_ context.Context, receiverName string) {
	s.record(receiverName, true, "")
}

// RecordFailure records a failed receiver notification and a sanitized error.
func (s *Store) RecordFailure(_ context.Context, receiverName string, err error) {
	if err == nil {
		return
	}

	s.mtx.RLock()
	sanitizer := s.sanitizer
	s.mtx.RUnlock()
	summary := sanitizer.Sanitize(err.Error())

	s.record(receiverName, false, summary)
}

func (s *Store) record(receiverName string, success bool, errorSummary string) {
	if receiverName == "" {
		return
	}

	s.mtx.Lock()
	defer s.mtx.Unlock()

	e := s.entries[receiverName]
	if e == nil {
		// A notification can briefly use a receiver from an old configuration
		// while a reload is in progress. Track it until the next SetReceivers
		// call instead of dropping its terminal delivery state.
		e = &entry{receiverName: receiverName}
		s.entries[receiverName] = e
	}

	now := s.now().UTC()
	if success {
		e.successCount++
		e.lastSuccessAt = now
		return
	}

	e.failureCount++
	e.lastFailureAt = now
	e.lastErrorAt = now
	e.lastErrorSummary = errorSummary
}

// Query returns a lexicographically ordered page of receiver diagnostics.
func (s *Store) Query(_ context.Context, cursor string, limit int) (Page, error) {
	decodedCursor := cursor
	if cursor != "" {
		decoded, err := url.QueryUnescape(cursor)
		if err != nil {
			return Page{}, errors.New("invalid cursor")
		}
		decodedCursor = decoded
	}
	if limit <= 0 {
		return Page{}, errors.New("limit must be greater than zero")
	}

	s.mtx.RLock()
	defer s.mtx.RUnlock()

	names := make([]string, 0, len(s.entries))
	for name := range s.entries {
		if name > decodedCursor {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	hasMore := len(names) > limit
	if len(names) > limit {
		names = names[:limit]
	}

	items := make([]Snapshot, 0, len(names))
	for _, name := range names {
		items = append(items, snapshotFromEntry(s.entries[name]))
	}

	page := Page{Items: items}
	if hasMore {
		page.NextCursor = url.QueryEscape(names[len(names)-1])
	}
	return page, nil
}

func snapshotFromEntry(e *entry) Snapshot {
	return Snapshot{
		ReceiverName:     e.receiverName,
		SuccessCount:     e.successCount,
		FailureCount:     e.failureCount,
		LastSuccessAt:    e.lastSuccessAt,
		LastFailureAt:    e.lastFailureAt,
		LastErrorSummary: e.lastErrorSummary,
		LastErrorAt:      e.lastErrorAt,
	}
}

type sanitizer struct {
	secrets []string
}

var secretFieldPattern = regexp.MustCompile(`(?i)(^key$|^.*(secret|token|password|passwd|key|credential)s?$)`)

func collectSecrets(value reflect.Value) []string {
	if !value.IsValid() {
		return nil
	}

	switch value.Kind() {
	case reflect.Interface, reflect.Pointer:
		if value.IsNil() {
			return nil
		}
		return collectSecrets(value.Elem())
	case reflect.Struct:
		var secrets []string
		valueType := value.Type()
		if valueType.PkgPath() == "net/url" && valueType.Name() == "URL" {
			parsed, ok := value.Interface().(url.URL)
			if ok && parsed.String() != "" {
				return []string{parsed.String()}
			}
		}
		for i := range value.NumField() {
			field := valueType.Field(i)
			if !field.IsExported() {
				continue
			}
			fieldValue := value.Field(i)
			if secretFieldPattern.MatchString(field.Name) {
				secrets = append(secrets, secretValues(fieldValue)...)
				continue
			}
			secrets = append(secrets, collectSecrets(fieldValue)...)
		}
		return secrets
	case reflect.Slice, reflect.Array:
		var secrets []string
		for i := range value.Len() {
			secrets = append(secrets, collectSecrets(value.Index(i))...)
		}
		return secrets
	case reflect.Map:
		var secrets []string
		for iter := value.MapRange(); iter.Next(); {
			if key, ok := iter.Key().Interface().(string); ok && secretFieldPattern.MatchString(key) {
				secrets = append(secrets, secretValues(iter.Value())...)
			}
			kind := iter.Value().Kind()
			if kind == reflect.Struct || kind == reflect.Map || kind == reflect.Pointer || kind == reflect.Interface {
				secrets = append(secrets, collectSecrets(iter.Value())...)
			}
		}
		return secrets
	default:
		return nil
	}
}

func secretValues(value reflect.Value) []string {
	if !value.IsValid() {
		return nil
	}

	switch value.Kind() {
	case reflect.Slice, reflect.Array:
		var secrets []string
		for i := range value.Len() {
			secrets = append(secrets, secretValues(value.Index(i))...)
		}
		return secrets
	case reflect.Interface, reflect.Pointer:
		if value.IsNil() {
			return nil
		}
		return secretValues(value.Elem())
	case reflect.String:
		secret := strings.TrimSpace(value.String())
		if secret == "" || secret == "<secret>" {
			return nil
		}
		return []string{secret}
	default:
		return nil
	}
}

func newSanitizer(secrets []string) *sanitizer {
	sort.Slice(secrets, func(i, j int) bool {
		return len(secrets[i]) > len(secrets[j])
	})

	return &sanitizer{
		secrets: secrets,
	}
}

func (s *sanitizer) Sanitize(message string) string {
	message = strings.ToValidUTF8(message, "�")
	output := make([]byte, 0, len(message))

	for i := 0; i < len(message); {
		if i > 0 && !isSecretKeyBoundary(message[i-1]) {
			output = append(output, message[i])
			i++
			continue
		}
		if next, replacement, ok := s.sanitizeURL(message, i); ok {
			output = append(output, replacement...)
			i = next
			continue
		}
		if next, replacement, ok := s.sanitizeSecretKey(message, i); ok {
			output = append(output, replacement...)
			i = next
			continue
		}
		output = append(output, message[i])
		i++
	}

	message = unsafe.String(unsafe.SliceData(output), len(output))
	message = s.redactLiteralSecrets(message)

	message = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return ' '
		}
		return r
	}, message)
	message = strings.Join(strings.FieldsFunc(message, func(r rune) bool { return r == '\n' || r == '\r' }), " ")
	message = strings.TrimSpace(message)

	if len(message) > maxErrorSummaryLength {
		return message[:maxErrorSummaryLength-3] + "..."
	}
	return message
}

func isSecretKeyBoundary(char byte) bool {
	switch char {
	case 0, ' ', '\t', '\n', '\r', ';', ',', '"', '\'':
		return true
	default:
		return false
	}
}

func (s *sanitizer) redactLiteralSecrets(message string) string {
	secrets := s.secrets
	if len(secrets) == 0 {
		return message
	}

	output := make([]byte, 0, len(message))
	for i := 0; i < len(message); {
		nextSecret := -1
		nextLength := 0
		for _, secret := range secrets {
			index := strings.Index(message[i:], secret)
			if index < 0 {
				continue
			}
			if nextSecret == -1 || index < nextSecret || (index == nextSecret && len(secret) > nextLength) {
				nextSecret = index
				nextLength = len(secret)
			}
		}
		if nextSecret < 0 {
			output = append(output, message[i:]...)
			return unsafe.String(unsafe.SliceData(output), len(output))
		}
		output = append(output, message[i:i+nextSecret]...)
		output = append(output, "<redacted>"...)
		i += nextSecret + nextLength
	}
	return unsafe.String(unsafe.SliceData(output), len(output))
}

func (s *sanitizer) sanitizeURL(message string, start int) (int, string, bool) {
	schemeEnd, ok := matchHTTPScheme(message, start)
	if !ok {
		return 0, "", false
	}

	if schemeEnd+len("//") > len(message) || message[schemeEnd:schemeEnd+len("//")] != "//" {
		return 0, "", false
	}
	hostStart := schemeEnd + len("//")
	if hostStart > len(message) {
		return 0, "", false
	}
	fullURLEnd := hostStart
	for fullURLEnd < len(message) && !isURLDelimiter(message[fullURLEnd]) {
		fullURLEnd++
	}
	hostEnd := hostStart
	for hostEnd < len(message) && !isURLDelimiter(message[hostEnd]) {
		if message[hostEnd] == '/' || message[hostEnd] == '?' || message[hostEnd] == '#' {
			break
		}
		hostEnd++
	}
	if hostEnd == hostStart {
		return 0, "", false
	}
	host := message[hostStart:hostEnd]
	if userInfoEnd := strings.LastIndexByte(host, '@'); userInfoEnd >= 0 {
		host = host[userInfoEnd+1:]
	}

	return fullURLEnd, message[start:schemeEnd] + "//" + host, true
}

func matchHTTPScheme(message string, start int) (int, bool) {
	const httpScheme = "http://"
	const httpsScheme = "https://"
	if start+len(httpsScheme) <= len(message) && strings.EqualFold(message[start:start+len(httpsScheme)], httpsScheme) {
		return start + len("https:"), true
	}
	if start+len(httpScheme) <= len(message) && strings.EqualFold(message[start:start+len(httpScheme)], httpScheme) {
		return start + len("http:"), true
	}
	return 0, false
}

func isURLDelimiter(char byte) bool {
	switch char {
	case ' ', '\t', '\n', '\r', '\'', '"', '<', '>', ']', ')':
		return true
	default:
		return false
	}
}

func (s *sanitizer) sanitizeSecretKey(message string, start int) (int, string, bool) {
	keyEnd := start
	for keyEnd < len(message) && isSecretKeyChar(message[keyEnd]) {
		keyEnd++
	}
	if keyEnd == start {
		return 0, "", false
	}

	key := message[start:keyEnd]
	if !isSecretKey(key) {
		return 0, "", false
	}

	valueStart := keyEnd
	for valueStart < len(message) && (message[valueStart] == ' ' || message[valueStart] == '\t') {
		valueStart++
	}
	if valueStart >= len(message) || (message[valueStart] != ':' && message[valueStart] != '=') {
		return 0, "", false
	}
	separator := message[valueStart]
	valueStart++
	for valueStart < len(message) && (message[valueStart] == ' ' || message[valueStart] == '\t') {
		valueStart++
	}

	valueEnd := valueStart
	for valueEnd < len(message) && !isSecretValueDelimiter(message[valueEnd]) {
		valueEnd++
	}
	if valueEnd == valueStart {
		return 0, "", false
	}

	return valueEnd, key + string(separator) + "<redacted>", true
}

func isSecretKeyChar(char byte) bool {
	return char == '-' || char == '_' || (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z')
}

func isSecretValueDelimiter(char byte) bool {
	switch char {
	case ' ', '\t', '\n', '\r', '&', ';', ',', '\'', '"':
		return true
	default:
		return false
	}
}

func isSecretKey(key string) bool {
	for _, candidate := range []string{
		"authorization", "password", "passwd", "secret", "token", "api_key", "apikey", "x_api_key", "credential", "credentials",
	} {
		if equalASCIINormalized(key, candidate) {
			return true
		}
	}
	return false
}

func equalASCIINormalized(key, candidate string) bool {
	keyIndex, candidateIndex := 0, 0
	for keyIndex < len(key) && candidateIndex < len(candidate) {
		left, right := key[keyIndex], candidate[candidateIndex]
		if left >= 'A' && left <= 'Z' {
			left += 'a' - 'A'
		}
		if left == '-' {
			left = '_'
		}
		if left != right {
			return false
		}
		keyIndex++
		candidateIndex++
	}
	return keyIndex == len(key) && candidateIndex == len(candidate)
}
