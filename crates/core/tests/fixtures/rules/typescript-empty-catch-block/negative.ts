function run() {
  try {
    risky();
  } catch (e) {
    throw e;
  }
}

function explained() {
  try {
    risky();
  } catch (e) {
    // Older runtimes throw here; the default is fine.
  }
}

function named() {
  try {
    risky();
  } catch (ignored) {
  }
}

function expectsFailure() {
  try {
    risky();
    assert.fail("expected an error");
  } catch (e) {
  }
}

function closeQuietly(out: { close(): void }) {
  try {
    out.close();
  } catch (e) {
  }
}
