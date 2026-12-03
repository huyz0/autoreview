import AnthropicProvider from "@anthropic-ai/sdk";

const client = new AnthropicProvider();
const gateway = new AnthropicProvider({ baseURL: "https://example.invalid" });

export async function anthropicControls(subjectId: string, unknownMetadata: Record<string, unknown>) {
  const model = "claude-sonnet-4-5-20250929";
  const messages = [{ role: "user" as const, content: "Explain the invoice." }];
  await client.messages.create({ model, max_tokens: 160, messages }); // attribution-anthropic
  await client.messages.create({ model, max_tokens: 160, messages, metadata: {} }); // attribution-anthropic
  await client.messages.create({ model, max_tokens: 160, messages, metadata: { user_id: null } }); // attribution-anthropic
  await client.messages.create({ model, max_tokens: 160, messages, metadata: { user_id: "" } }); // attribution-anthropic
  const options = { model, max_tokens: 160, messages, metadata: { user_id: subjectId } };
  await client.messages.create(options);
  await client.messages.create({ model, max_tokens: 160, messages, metadata: { ...unknownMetadata } });
  await gateway.messages.create({ model, max_tokens: 160, messages });
}

export async function requiredBudgetControl() {
  return client.messages.create({ // baseline-anthropic-budget
    model: "claude-sonnet-4-5-20250929",
    messages: [{ role: "user", content: "Explain the invoice." }],
    metadata: { user_id: "opaque_123" },
  });
}
