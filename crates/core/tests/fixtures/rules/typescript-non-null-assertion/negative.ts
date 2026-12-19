function get(m: Map<string, number>, key: string): number {
  const v = m.get(key);
  if (v === undefined) throw new Error("missing");
  return v;
}

function cached(m: Map<string, number>, key: string): number {
  if (!m.has(key)) m.set(key, key.length);
  return m.get(key)!;
}

function first(values: number[], match: RegExpExecArray): number {
  const head = values[0]!;
  return head + Number(match[1]!);
}

function lastSegment(path: string): string {
  const parts = path.split("/");
  const name = parts.at(-1)!;
  const extension = path.split(".").pop()!;
  return name + extension;
}

function drain(stack: number[]): number {
  let total = 0;
  while (stack.length > 0) {
    total += stack.pop()!;
  }
  return total;
}

function suppressed(value: string | undefined): string {
  // eslint-disable-next-line @typescript-eslint/no-non-null-assertion
  return value!;
}
