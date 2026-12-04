import Anthropic from "@anthropic-ai/sdk";
import OpenAI from "openai";

export async function anthropicPayload(model) {
    const client = new Anthropic();
    const response = await client.messages.create({model, messages: [], max_tokens: 64}); // request: anthropic
    const raw = response.content[0].text;
    return JSON.parse(raw); // finding: anthropic
}

export async function openaiPayload(model) {
    const client = new OpenAI();
    const response = await client.chat.completions.create({model, messages: []}); // request: openai
    return JSON.parse(response.choices[0].message.content); // finding: openai
}

export async function checkedAnthropic(model) {
    const client = new Anthropic();
    const response = await client.messages.create({model, messages: [], max_tokens: 64});
    if (response.stop_reason !== "end_turn") return null;
    return JSON.parse(response.content[0].text);
}

export async function checkedOpenAI(model) {
    const client = new OpenAI();
    const response = await client.chat.completions.create({model, messages: []});
    if (response.choices[0].message.refusal != null) return null;
    return JSON.parse(response.choices[0].message.content);
}

export async function displayOnly(model) {
    const client = new OpenAI();
    const response = await client.chat.completions.create({model, messages: []});
    return response.choices[0].message.content;
}

export async function localDecoder(model, JSON) {
    const client = new OpenAI();
    const response = await client.chat.completions.create({model, messages: []});
    return JSON.parse(response.choices[0].message.content);
}
