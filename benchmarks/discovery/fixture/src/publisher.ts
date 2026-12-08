type Draft = { id: string; validated: boolean; approved: boolean };

type Publisher = {
  discard(id: string): void;
  publish(id: string): void;
};

export function publishDraft(draft: Draft, publisher: Publisher, recordReceipt: (id: string) => void) {
  if (!draft.validated) {
    publisher.discard(draft.id);
    return 'invalid';
  }
  if (!draft.approved) return 'awaiting-approval';
  publisher.publish(draft.id);
  recordReceipt(draft.id);
  return 'published';
}
