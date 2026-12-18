function get(m: Map<string, number>, key: string): number {
  const v = m.get(key);
  if (v === undefined) throw new Error("missing");
  return v;
}

function guarded(m: Map<string, number>, key: string): number {
  if (m.has(key)) {
    return m.get(key)!;
  }
  return 0;
}

function lastColumn(source: string, offset: number): number {
  const lines = source.slice(0, offset).split("\n");
  const last = lines.at(-1)!;
  const ext = "a.b".split(".").pop()!;
  const head = source.split("/")[0]!;
  return last.length + ext.length + head.length;
}

function suppressed(params?: { start: number }): number {
  // eslint-disable-next-line @typescript-eslint/no-non-null-assertion
  const { start } = params!;
  return start;
}
