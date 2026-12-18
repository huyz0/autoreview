function check(a, b) {
  return a === b;
}
function checkNull(a) {
  return a == null;
}
function checkReversed(a) {
  return undefined != a && null != a;
}
function isText(a) {
  return typeof a == "string" || "number" == typeof a;
}
function isEmpty(items) {
  return items.length == 0 || 1 != items.length;
}
