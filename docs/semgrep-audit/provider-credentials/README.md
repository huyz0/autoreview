# Provider credential replay

The native static checks report literal credentials in bound Go, Python,
JavaScript, Java, and Ruby SDK calls. A shared rule detects recognized provider
key shapes in direct Go, JavaScript, Python, Ruby, and Java assignments. The
checks register literal ranges so overlapping findings omit credential text.

Run the replay with a built AutoReview CLI and a checkout containing the pinned
Semgrep rules commit.

```sh
python3 docs/semgrep-audit/provider-credentials/replay.py \
  /path/to/autoreview /path/to/semgrep-rules \
  --receipt /tmp/provider-credentials.json
```

The replay checks 33 reported positives and 56 clean markers from unchanged
pinned fixtures plus 38 independent controls. The receipt records seven
unmatched positive markers. Four additional adaptations preserve the pinned
credential literals while adding Ruby library imports or using current Java
SDK builder owners. All four adapted positives reported and all ten adapted
clean markers stayed quiet. The other three raw misses use two abbreviated
project key strings and one unbound legacy Python constructor. Independent
controls verify imported clients with a credential-shaped project key and
an explicitly imported legacy constructor.

The replay scans the full JSON report and CLI output for detected credential
text. The receipt records hashes, locations, and unrelated linter and type
coverage issues for the Go fixtures, which lack a buildable Go module.

The Java adapters use the Anthropic OkHttp client builder and the Google Gen AI
client builder. Ruby recognizes the Anthropic and current OpenAI `api_key`
keyword and the Ruby OpenAI library's `access_token` keyword.
[Anthropic Java SDK](https://github.com/anthropics/anthropic-sdk-java)
[Google Gen AI Java SDK](https://github.com/googleapis/java-genai)
[Anthropic Ruby SDK](https://github.com/anthropics/anthropic-sdk-ruby)
[OpenAI Ruby SDK](https://github.com/openai/openai-ruby)
[Ruby OpenAI library](https://github.com/alexrudall/ruby-openai)
