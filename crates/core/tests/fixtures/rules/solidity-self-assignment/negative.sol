contract Sample { function f(uint value, uint next) external pure returns (uint) { value = next; return value; } }
