use autoreview_core::run_framework_checks;
use autoreview_test_support::init_repo;

const RULE: &str = "csharp-weak-randomness-for-cryptographic-key";

#[test]
fn follows_system_random_bytes_only_to_resolved_crypto_key_sinks() {
    let path = "Program.cs";
    let source = r#"using System;
using System.Security.Cryptography;
class Example {
    void Generate() {
        var rng = new System.Random();
        byte[] key = new byte[16];
        rng.NextBytes(key);
        SymmetricAlgorithm cipher = Aes.Create();
        cipher.Key = key; // report: csharp-weak-randomness-for-cryptographic-key

        var rng2 = new System.Random();
        byte[] key2 = new byte[16];
        rng2.NextBytes(key2);
        var gcm = new AesGcm(key2); // report: csharp-weak-randomness-for-cryptographic-key

        var rng3 = new System.Random();
        byte[] key3 = new byte[16];
        rng3.NextBytes(key3);
        var ccm = new AesCcm(key3); // report: csharp-weak-randomness-for-cryptographic-key

        var rng4 = new System.Random();
        byte[] key4 = new byte[16];
        rng4.NextBytes(key4);
        var chacha = new ChaCha20Poly1305(key4); // report: csharp-weak-randomness-for-cryptographic-key

        var secure = RandomNumberGenerator.Create();
        byte[] secureKey = new byte[16];
        secure.GetBytes(secureKey);
        var safe = new AesGcm(secureKey);

        var unused = new System.Random();
        byte[] nonKey = new byte[16];
        unused.NextBytes(nonKey);
        Console.WriteLine(nonKey.Length);

        var unrelated = new Other();
        unrelated.Key = key;
    }

    void SameConditionalBranch(bool choose) {
        var rng = new System.Random();
        SymmetricAlgorithm cipher = Aes.Create();
        if (choose) {
            byte[] branchKey = new byte[16];
            rng.NextBytes(branchKey);
            cipher.Key = branchKey; // report: csharp-weak-randomness-for-cryptographic-key
        }
    }

    void DifferentBranches(bool choose) {
        var rng = new System.Random();
        SymmetricAlgorithm cipher = Aes.Create();
        if (choose) {
            byte[] sameName = new byte[16];
            rng.NextBytes(sameName);
        } else {
            byte[] sameName = new byte[16];
            cipher.Key = sameName;
        }
    }

    void SeparateBlocks() {
        var rng = new System.Random();
        SymmetricAlgorithm cipher = Aes.Create();
        {
            byte[] sameName = new byte[16];
            rng.NextBytes(sameName);
        }
        {
            byte[] sameName = new byte[16];
            cipher.Key = sameName;
        }
    }

    void ConditionalCallWithoutBraces(bool choose) {
        var rng = new System.Random();
        SymmetricAlgorithm cipher = Aes.Create();
        byte[] conditionalKey = new byte[16];
        if (choose) rng.NextBytes(conditionalKey);
        cipher.Key = conditionalKey;
    }

    void OverwrittenBeforeSink() {
        var rng = new System.Random();
        byte[] overwritten = new byte[16];
        rng.NextBytes(overwritten);
        overwritten = new byte[16];
        SymmetricAlgorithm cipher = Aes.Create();
        cipher.Key = overwritten;
    }

    void OverwrittenAfterSink() {
        var rng = new System.Random();
        byte[] retained = new byte[16];
        rng.NextBytes(retained);
        SymmetricAlgorithm cipher = Aes.Create();
        cipher.Key = retained; // report: csharp-weak-randomness-for-cryptographic-key
        retained = new byte[16];
    }

    void DeferredClosure() {
        var rng = new System.Random();
        byte[] deferredKey = new byte[16];
        System.Action deferred = () => rng.NextBytes(deferredKey);
        SymmetricAlgorithm cipher = Aes.Create();
        cipher.Key = deferredKey;
    }
}
class Other { public byte[] Key { get; set; } }
"#;
    let repo = init_repo(&[(path, source)]);
    let mut actual: Vec<_> = run_framework_checks(repo.path(), &[path.into()])
        .into_iter()
        .filter_map(|finding| {
            (finding.source.rule_id.as_deref() == Some(RULE))
                .then_some(finding.location.range.start_line)
        })
        .collect();
    actual.sort_unstable();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(line, text)| text.contains("// report: ").then_some(line as u32 + 1))
        .collect();
    assert_eq!(actual, expected);
}
