contract C { function f(bool ready, bool safe) pure external returns (bool) { return ready && ready; } }
