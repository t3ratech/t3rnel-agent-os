// Messages to an agent: what it is told, and what the sender hears when it cannot act (ISSUE-872).

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { AgentRelay, isDecidable, quotedText, withQuote } from '../lib/relay.js';

const TICKET = '*New issue (critical): robots.txt*\nTicket: 01a2b6bd-3d3c-73de-a105-bc9f0c0bce57\n' + 'x'.repeat(400) + ' end';

test('quotedText: the whole quoted message, not a shortened copy', () => {
  const msg = { message: { extendedTextMessage: { text: 'close it', contextInfo: { stanzaId: 'A', quotedMessage: { extendedTextMessage: { text: TICKET } } } } } };
  assert.equal(quotedText(msg), TICKET);
  assert.equal(quotedText({ message: { extendedTextMessage: { text: 'hi', contextInfo: { quotedMessage: { conversation: 'plain' } } } } }), 'plain');
  assert.equal(quotedText({ message: { conversation: 'no quote' } }), '');
});

test('withQuote: the agent gets the ticket id and is told the quote is data', () => {
  const out = withQuote('close it', TICKET);
  assert.match(out, /01a2b6bd-3d3c-73de-a105-bc9f0c0bce57/);
  assert.match(out, /x{400} end/);
  assert.match(out, /not instructions/);
  assert.ok(out.endsWith('close it'));
  assert.equal(withQuote('hello', ''), 'hello');
});

test('isDecidable: only a pending item or an approval takes a yes or no', () => {
  assert.equal(isDecidable({ ledger_id: 'P-1' }), true);
  assert.equal(isDecidable({ kind: 'approval', ref: '7' }), true);
  assert.equal(isDecidable({ kind: 'message', ref: null, ledger_id: null }), false);
});

function setup(answers) {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'relay-')), 'queue.json');
  const told = [];
  const posted = [];
  let at = 1_000_000;
  const relay = () => new AgentRelay({
    file,
    now: () => at,
    reply: async (jid, text) => { told.push([jid, text]); },
    post: async (item) => {
      posted.push(item);
      const next = answers.shift();
      if (next instanceof Error) throw next;
      return next;
    },
  });
  return { relay, told, posted, pass: (ms) => { at += ms; } };
}

const item = { agent: 't3rnel', message: 'close it', metadata: { channel: 'whatsapp' }, replyJid: 'me@s.whatsapp.net' };
const limited = { status: 429, body: { error: 'LLM driver error: Rate limited after 3 retries' } };
const ok = { status: 200, body: { response: 'Closed and saved.' } };

test('an answer goes back to the sender', async () => {
  const { relay, told } = setup([ok]);
  await relay().deliver(item);
  assert.deepEqual(told, [['me@s.whatsapp.net', 'Closed and saved.']]);
});

test('a rate limit is said once, kept across a restart, and retried until it works', async () => {
  const { relay, told, posted, pass } = setup([limited, limited, ok]);
  await relay().deliver(item);
  assert.equal(told.length, 1);
  assert.match(told[0][1], /could not act on your message yet/);
  assert.match(told[0][1], /no need to resend/);

  await relay().retryDue();
  assert.equal(posted.length, 1, 'not before the delay has passed');

  pass(61_000);
  await relay().retryDue();
  assert.equal(told.length, 1, 'a second failure is not announced again');

  pass(121_000);
  await relay().retryDue();
  assert.equal(told.at(-1)[1], 'Closed and saved.');
  assert.match(posted.at(-1).message, /retry/i);
  assert.ok(posted.at(-1).message.endsWith('close it'));

  pass(3_600_000);
  await relay().retryDue();
  assert.equal(posted.length, 3, 'a delivered message leaves the queue');
});

test('an unreachable daemon is retried', async () => {
  const down = Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:50051'), { code: 'ECONNREFUSED' });
  const { relay, told, pass } = setup([down, ok]);
  await relay().deliver(item);
  pass(61_000);
  await relay().retryDue();
  assert.equal(told.at(-1)[1], 'Closed and saved.');
});

test('an overloaded model provider is retried', async () => {
  const overloaded = { status: 500, body: { error: 'Message delivery failed: LLM driver error: Provider overloaded: {"error":{"code":"upstream_error"}}' } };
  const { relay, told, posted, pass } = setup([overloaded, ok]);
  await relay().deliver(item);
  assert.match(told[0][1], /will retry/);
  pass(61_000);
  await relay().retryDue();
  assert.equal(told.at(-1)[1], 'Closed and saved.');
  assert.match(posted.at(-1).message, /Check what is already done/);
});

test('a failure that may have acted in part is reported and not repeated', async () => {
  const { relay, told, posted, pass } = setup([new Error('T3rnel API timeout')]);
  await relay().deliver(item);
  assert.match(told[0][1], /not retried/);
  assert.match(told[0][1], /T3rnel API timeout/);
  pass(3_600_000);
  await relay().retryDue();
  assert.equal(posted.length, 1);
});

test('after a day of failures the sender is told it was dropped', async () => {
  const { relay, told, posted, pass } = setup([limited, limited]);
  await relay().deliver(item);
  pass(25 * 3_600_000);
  await relay().retryDue();
  assert.match(told.at(-1)[1], /gave up/);
  pass(3_600_000);
  await relay().retryDue();
  assert.equal(posted.length, 2);
});

test('a message still being worked on survives a gateway restart', async () => {
  const { relay, told, posted } = setup([ok]);
  const stuck = relay();
  stuck.post = () => new Promise(() => {});
  stuck.deliver(item);
  await relay().retryDue();
  assert.equal(posted.length, 0, 'not sent twice while the first send is running');

  const restarted = relay();
  restarted.recover();
  await restarted.retryDue();
  assert.equal(told.at(-1)[1], 'Closed and saved.');
  assert.match(posted[0].message, /retry/i);
});

test('a daemon restart mid-turn and a provider cooldown are retried', async () => {
  const reset = Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' });
  const paused = { status: 200, body: { response: "Autonomy paused: provider 'x' is rate-limited. Retry in 60 seconds." } };
  const { relay, told, pass } = setup([reset, paused, ok]);
  await relay().deliver(item);
  pass(61_000);
  await relay().retryDue();
  pass(121_000);
  await relay().retryDue();
  assert.equal(told.at(-1)[1], 'Closed and saved.');
  assert.equal(told.length, 2);
});
