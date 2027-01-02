// @vitest-environment node
import { describe, expect, it } from 'vitest';
import { ResendInboundClient } from '../src/webhooks/resend-inbound-client';

const value = '1:fixture:example:AmazonSES';
const feedback = { name: 'Feedback-ID', value };

async function parse(headers: unknown) {
  const client = new ResendInboundClient({
    apiKey: 'fixture',
    fetchImpl: async () => Response.json({ data: { id: 'sample', headers } }),
  });
  return client.fetchReceivedEmail('sample');
}

describe('Receiving header exclusions', () => {
  it('keeps a missing Feedback-ID eligible', async () => {
    expect((await parse({})).original?.excluded).toBe(false);
  });

  it.each(['Feedback-ID', 'FeEdBaCk-Id', 'feedback-id'])('preserves exact %s without excluding it', async name => {
    const email = await parse({ [name]: value });
    expect(email.rawHeaders['feedback-id']).toBe(value);
    expect(email.original?.excluded).toBe(false);
  });

  it.each(['Feedback-ID-Extra', 'FeEdBaCk-IdX', 'feedback-id-', 'feedback-id0'])('still excludes %s', async name => {
    expect((await parse({ [name]: value })).original?.excluded).toBe(true);
  });

  it.each([
    'X-Auto-Response-Suppress', 'X-Loop', 'X-Failed-Recipients', 'X-Torchlink-Trace',
    'X-Internal-Forward', 'X-System-Notice', 'Resent-From', 'Feedback-ID-Extra',
  ])('keeps %s effective on either side of the exact header', async name => {
    const blocked = { name, value: 'fixture' };
    for (const headers of [[feedback, blocked], [blocked, feedback]]) {
      expect((await parse(headers)).original?.excluded).toBe(true);
    }
  });
});
