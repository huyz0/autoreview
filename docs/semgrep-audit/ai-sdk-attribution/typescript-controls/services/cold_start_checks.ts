import OpenAI from "openai";
import Anthropic from "@anthropic-ai/sdk";

export async function probe() {
  await new OpenAI().responses.create({ model: "gpt-4.1", input: "Reply alive." });
  await new Anthropic().messages.create({
    model: "claude-sonnet-4-5-20250929",
    max_tokens: 12,
    messages: [{ role: "user", content: "Reply alive." }],
  });
}
