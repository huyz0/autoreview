contract Sample { function f(bool c, uint a, uint b) external pure returns (uint) { return c ? a : b; } }
