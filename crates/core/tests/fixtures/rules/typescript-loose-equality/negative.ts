function check(a: any, b: any): boolean {
  return a === b;
}
function checkNull(a: any): boolean {
  return a == null;
}
function checkReversed(a: any): boolean {
  return undefined != a && null != a;
}
function isText(a: any): boolean {
  return typeof a == "string" || "number" == typeof a;
}
function isEmpty(items: any[]): boolean {
  return items.length == 0 || 1 != items.length;
}
