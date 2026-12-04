"""Adjacent rule contracts for source-only tests of repeated values and cleanup."""

from textwrap import dedent


JAVA = "controls/java/BooleanChoices.java"
ASSERTS = "controls/python/test_assertion_boundaries.py"
PYTHON_FINALLY = "controls/python/cleanup_boundaries.py"
JS_FINALLY = "controls/js/cleanup_boundaries.js"
RUBY_ENSURE = "controls/ruby/cleanup_boundaries.rb"


def source(text):
    return dedent(text).strip() + "\n"


AUTHORED = {
    JAVA: source('''
        class BooleanChoices {
            static boolean repeatedAnd(boolean ready) {
                return ready && ready; // control: repeated-logical-and
            }

            static boolean repeatedOr(boolean ready) {
                return ready || ready; // control: repeated-logical-or
            }

            static boolean equality(boolean ready) {
                return ready == ready; // control: stable-self-equality
            }

            static boolean independent(boolean ready, boolean allowed) {
                return ready && allowed; // control: independent-logical-operands
            }

            static boolean repeatedRead(java.util.function.BooleanSupplier poll) {
                return poll.getAsBoolean() && poll.getAsBoolean(); // control: repeated-calls-have-separate-results
            }
        }
        '''),
    ASSERTS: source('''
        def test_discarded_comparison():
            observed = len(("red", "blue"))
            expected = 2
            observed == expected  # control: discarded-equality-in-test


        def test_literal_success():
            assert True  # control: literal-success-assertion


        def test_asserted_comparison():
            observed = len(("red", "blue"))
            expected = 2
            assert observed == expected  # control: meaningful-result-assertion
        '''),
    PYTHON_FINALLY: source('''
        def override_return():
            try:
                return "prepared"
            finally:
                return "cleanup"  # control: python-transfer-leaves-finally


        def separate_callback(cleanup):
            try:
                return "prepared"
            finally:
                def finish():
                    return "cleanup"  # control: python-nested-function-return
                cleanup(finish())
        '''),
    JS_FINALLY: source('''
        export function overrideReturn() {
            try {
                return "prepared";
            } finally {
                return "cleanup"; // control: javascript-return-leaves-finally
            }
        }

        export function separateCallback(cleanup) {
            try {
                return "prepared";
            } finally {
                function finish() {
                    return "cleanup"; // control: javascript-nested-function-return
                }
                cleanup(finish());
            }
        }
        '''),
    RUBY_ENSURE: source('''
        def override_return
          return "prepared"
        ensure
          return "cleanup" # control: ruby-return-leaves-ensure
        end

        def preserve_return(logger)
          return "prepared"
        ensure
          logger.call("cleanup") # control: ruby-cleanup-without-transfer
        end
        '''),
}
