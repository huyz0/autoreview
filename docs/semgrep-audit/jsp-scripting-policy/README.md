# JSP scripting authoring policy

This replay starts at 65446c7231c4bd53ec069b71d9d7c46acbc5cefa and uses that checkpoint's archived test-built AutoReview executable. The Semgrep source comes from a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2. The unmodified no-scriptlets definition matches a broad classic JSP delimiter expression other than <%@. Its source pin marks the empty scriptlet at line 5, declaration at 10, statement scriptlet at 13 and script expression at 20. It marks the page directive at line 3 clean.

| Baseline phase | Exact current output |
| --- | --- |
| Unmodified raw pin | No finding. |
| Unmodified pin under a matched scripting-invalid property group | No finding. The relocation preserves bytes and line numbers. |
| Authored policy on and policy off | jsp-unescaped-request-parameter at app/src/main/webapp/WEB-INF/views/narrow/adjacent.jsp:2 only. |
| Malformed authored templates | No recorded skip. The classic lexer can return no result after an unterminated scripting token, and the archived dispatcher ignores .jspx. |

The exact adjacent rule selection also includes jsp-spring-eval-request-parameter, which stays quiet. The archived classic JSP lexer masks all scripting tokens before the existing EL and Spring checks. It does not expose scripting tokens for a policy rule. JSPX has no archived template dispatch. The companion JSPX EL input remains quiet at line 2 although the otherwise equivalent classic JSP reports. This is a file-format limitation. The replay independently verifies the XML fixtures' namespace-bound element inventory and records the malformed JSPX parse failure.

## Classification and policy

The JSP specification distinguishes declarations, statement scriptlets and script expressions. An explicit scripting-invalid value of true rejects all three at translation time, including an empty scripting element. Page and taglib directives, JSP comments, JSP EL and ordinary template output have independent roles. Deployments can allow scripting by leaving the setting unspecified or setting it to false. The bounded candidate is a violation of an already declared authoring policy. [Jakarta Server Pages 3.1 specification](https://jakarta.ee/specifications/pages/3.1/jakarta-server-pages-spec-3.1)

A JSP comment suppresses content before translation. A classic HTML comment is template text, so a scripting token inside it remains active. The JSP escape for a literal opener in template text inserts a backslash between the angle bracket and the percent character. In a scripting element, an escaped closer remains part of the Java text. The authored controls also exercise HTML entities. A JSPX parser identifies scripting elements by the standard JSP namespace URI. Namespace aliases resolve to the same element kinds, while comments, CDATA, escaped text and a similarly named element in another namespace do not. [JSP quoting and scripting syntax](https://jakarta.ee/specifications/pages/3.1/jakarta-server-pages-spec-3.1) · [Apache Jasper JSP document parser](https://github.com/apache/tomcat/blob/10.1.31/java/org/apache/jasper/compiler/JspDocumentParser.java)

The authored application declares exact URL patterns in WEB-INF/web.xml. The strict group contains an explicit scripting-invalid value at line 10. The replay creates identical templates under separate true and false descriptors and has a separate explicit false legacy group. A future rule can start with directly owned .jsp and .jspx files at a unique, literal matching property group. Static includes share the parent's translation-unit policy under the specification, so a fragment outside direct file matching needs include ownership proof. Combining descriptors, overlapping servlet mappings or properties and unresolved resource ownership require additional deployment evidence. [JSP property groups and scripting settings](https://jakarta.ee/specifications/pages/3.1/jakarta-server-pages-spec-3.1) · [Apache Jasper configuration resolution](https://github.com/apache/tomcat/blob/10.1.31/java/org/apache/jasper/compiler/JspConfig.java)

## Exact bounded candidate anchors

| Source | Expected under the explicit declaration |
| --- | --- |
| Relocated pin with policy true | Lines 5, 10, 13 and 20. The directive at 3 stays quiet. |
| strict/classic.jsp | Lines 3, 4, 5, 6, 8 and 11. JSP comments and escaped/plain text stay quiet at 7, 9 and 10. |
| strict/document.jspx | Lines 4, 5 and 6. The directives, XML comments, CDATA and unrelated namespace stay quiet. |
| strict/plain.jsp | Line 2. The text/plain and isELIgnored settings leave the separate scripting policy in force. |
| Same authored strict views with policy false | No scripting-policy findings. |
| The default or legacy views and literal HTML | No scripting-policy findings. |
| Strict static include | Its directive stays quiet. The included fragment needs parent translation-unit resolution. |
| Malformed strict JSP and JSPX | Suppress a scripting diagnosis when proof of the complete element is unavailable. |

Thirty-five authored control anchors cover this distinction. The two static passes matched byte-for-byte. The supervisor recorded zero adopted children and PID 1's zombie count stayed at 41. No JSPs, application code or Java compilers were executed.

~~~bash
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 100 -- \
  python3 docs/semgrep-audit/jsp-scripting-policy/replay.py \
    /workspace/audit-runtime/verified-clis/aws-java-node-sdk-65446c72 \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/jsp-scripting-policy/baseline.json
~~~
