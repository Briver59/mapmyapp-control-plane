#!/usr/bin/env node
/**
 * Safe Relay-Handoff Left-Rail Cleaner for MapMyApp Autopilot.
 * Archives ONLY older asleep (RUN_STATE_IDLE) MapMyApp Autopilot chats once
 * the current runner is confirmed active. Never deletes transcripts and never
 * touches running or unrelated chats.
 */

export async function archiveSleepyAutopilotBuilders({
  lsAddress = process.env.ANTIGRAVITY_LS_ADDRESS || '',
  csrfToken = process.env.ANTIGRAVITY_CSRF_TOKEN || '',
  currentConversationId = process.env.ANTIGRAVITY_CONVERSATION_ID || '',
  fetchFn = fetch,
} = {}) {
  if (!lsAddress || !csrfToken) {
    return { archivedIds: [], skippedReason: 'LS_ENV_UNAVAILABLE' };
  }

  const headers = {
    'Content-Type': 'application/json',
    'Connect-Protocol-Version': '1',
    'x-antigravity-csrf-token': csrfToken,
  };

  const listRes = await fetchFn(
    `http://${lsAddress}/product.v1.ConversationService/ListConversations`,
    {
      method: 'POST',
      headers,
      body: JSON.stringify({ pageSize: 25, includeArchived: false }),
      signal: AbortSignal.timeout(10_000),
    },
  );
  if (!listRes.ok) {
    return { archivedIds: [], skippedReason: `LIST_HTTP_${listRes.status}` };
  }

  const listJson = await listRes.json().catch(() => ({}));
  const conversations = Array.isArray(listJson?.conversations) ? listJson.conversations : [];
  const archivedIds = [];

  for (const conv of conversations) {
    const id = String(conv?.id || '');
    if (!id || id === currentConversationId) continue;
    const summary = String(conv?.state?.summary || '');
    const runState = String(conv?.state?.runState || '');
    const isAutopilotChat = summary.startsWith('MAPMYAPP AUTOPILOT');
    if (!isAutopilotChat || runState !== 'RUN_STATE_IDLE') continue;

    try {
      const updRes = await fetchFn(
        `http://${lsAddress}/product.v1.ConversationService/UpdateConversation`,
        {
          method: 'POST',
          headers,
          body: JSON.stringify({
            conversationId: id,
            annotations: { archived: true },
          }),
          signal: AbortSignal.timeout(8_000),
        },
      );
      if (updRes.ok) {
        archivedIds.push(id);
      }
    } catch {
      // Ignore single-item archive failures cleanly
    }
  }

  return { archivedIds, skippedReason: null };
}

const isDirectCli =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/'));

if (isDirectCli) {
  archiveSleepyAutopilotBuilders()
    .then((res) => {
      process.stdout.write(`${JSON.stringify(res)}\n`);
    })
    .catch((err) => {
      process.stdout.write(
        `${JSON.stringify({ archivedIds: [], skippedReason: err instanceof Error ? err.message : 'ERROR' })}\n`,
      );
    });
}
