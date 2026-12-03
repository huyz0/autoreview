contract Sample { function f(bool flag, bool other) external pure returns (bool) { return flag ? other : false; } }
