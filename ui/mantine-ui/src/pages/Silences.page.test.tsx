import { Suspense } from 'react';

import { render, screen } from '@test-utils';
import { vi } from 'vitest';

import { SilencesPage } from './Silences.page';

const silences = [
  {
    id: '00000000-0000-4000-8000-000000000001',
    status: { state: 'active' as const },
    startsAt: '2026-01-02T02:04:05Z',
    updatedAt: '2026-01-02T03:04:05Z',
    createdAt: '2026-01-02T03:04:05Z',
    endsAt: '2026-01-02T04:04:05Z',
    createdBy: 'alice',
    comment: 'Handover: database incident rule',
    matchers: [{ name: 'alertname', value: 'HandoverIncident', isRegex: false, isEqual: true }],
  },
];

describe('SilencesPage', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          new Response(JSON.stringify(silences), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          })
      )
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('renders creator, creation time, comment, and matchers', async () => {
    render(
      <Suspense fallback="Loading silences">
        <SilencesPage />
      </Suspense>
    );

    expect(await screen.findByText('alice')).toBeInTheDocument();
    expect(screen.getByText('Handover: database incident rule')).toBeInTheDocument();
    expect(screen.getByText('2026-01-02 03:04:05')).toBeInTheDocument();
    expect(screen.getByText('alertname=HandoverIncident')).toBeInTheDocument();
    expect(screen.getByText('active')).toBeInTheDocument();
    expect(screen.getByText('1 rule')).toBeInTheDocument();
  });
});
