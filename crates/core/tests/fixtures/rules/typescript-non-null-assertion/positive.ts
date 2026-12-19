// eslint-disable-next-line @typescript-eslint/no-non-null-assertion
function get(m: Map<string, number>, key: string): number {
  return m.get(key)!;
}
