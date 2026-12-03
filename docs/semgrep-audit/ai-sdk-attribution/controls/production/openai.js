import { OpenAI as Provider } from "openai";

const client = new Provider();
const gateway = new Provider({ baseURL: "https://example.invalid/v1" });

export async function openAiControls(subjectId, overrides) {
  await client.responses.create({ model: "gpt-4.1", input: "Explain the invoice." }); // attribution-openai
  await client.responses.create({ model: "gpt-4.1", input: "Explain the invoice.", safety_identifier: null }); // attribution-openai
  await client.responses.create({ model: "gpt-4.1", input: "Explain the invoice.", safety_identifier: "" }); // attribution-openai
  const omitted = { model: "gpt-4.1", input: "Explain the invoice." };
  await client.responses.create(omitted); // attribution-openai
  const options = { model: "gpt-4.1", input: "Explain the invoice.", safety_identifier: subjectId };
  await client.responses.create(options);
  await client.responses.create({ model: "gpt-4.1", input: "Explain the invoice.", ...overrides });
  await gateway.responses.create({ model: "gpt-4.1", input: "Internal gateway request." });
}

export async function otherBackend(service) {
  await service.responses.create({ input: "Private service request." });
}

export async function budgetDetectorControl() {
  return client.chat.completions.create({ // baseline-openai-budget
    model: "gpt-4.1",
    messages: [{ role: "user", content: "Explain the invoice." }],
  });
}

export async function configuredGateway() {
  const privateClient = new Provider();
  privateClient.baseURL = "https://example.invalid/v1";
  return privateClient.responses.create({ input: "Gateway request." });
}
