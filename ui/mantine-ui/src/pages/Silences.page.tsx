import { Badge, Group, Table, Text, Title } from '@mantine/core';

import { type Silence, useSilences } from '@/data/silences';

const stateColors: Record<Silence['status']['state'], string> = {
  active: 'green',
  pending: 'yellow',
  expired: 'gray',
};

function formatDateTime(value?: string): string {
  if (!value) {
    return '—';
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'UTC',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  })
    .format(date)
    .replace(',', '');
}

function matcherSummary(silence: Silence): string {
  return silence.matchers
    .map((matcher) => {
      const operator = matcher.isRegex
        ? matcher.isEqual
          ? '=~'
          : '!~'
        : matcher.isEqual
          ? '='
          : '!=';
      return `${matcher.name}${operator}${matcher.value}`;
    })
    .join(', ');
}

export function SilencesPage() {
  const { data: silences } = useSilences();

  return (
    <div>
      <Group justify="space-between" mb="md">
        <Title order={2}>Silences</Title>
        <Text size="sm" c="dimmed">
          {silences.length} rule{silences.length === 1 ? '' : 's'}
        </Text>
      </Group>

      <Table striped highlightOnHover withTableBorder>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>State</Table.Th>
            <Table.Th>Creator</Table.Th>
            <Table.Th>Created at (UTC)</Table.Th>
            <Table.Th>Comment</Table.Th>
            <Table.Th>Matchers</Table.Th>
            <Table.Th>Ends at (UTC)</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {silences.map((silence) => (
            <Table.Tr key={silence.id}>
              <Table.Td>
                <Badge color={stateColors[silence.status.state]} variant="light">
                  {silence.status.state}
                </Badge>
              </Table.Td>
              <Table.Td>{silence.createdBy || '—'}</Table.Td>
              <Table.Td>{formatDateTime(silence.createdAt)}</Table.Td>
              <Table.Td>{silence.comment || '—'}</Table.Td>
              <Table.Td>
                <Text size="sm" style={{ whiteSpace: 'normal', wordBreak: 'break-word' }}>
                  {matcherSummary(silence)}
                </Text>
              </Table.Td>
              <Table.Td>{formatDateTime(silence.endsAt)}</Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </div>
  );
}
