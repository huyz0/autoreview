"use strict";

const data = JSON.parse(document.querySelector("#report-data").textContent);
const run = data.run;
const $ = (id) => document.getElementById(id);

function element(tag, value, className) {
  const node = document.createElement(tag);
  if (value != null) node.textContent = value;
  if (className) node.className = className;
  return node;
}

function link(label, href) {
  const node = element("a", label);
  node.href = href;
  return node;
}

function inlineCode(node) {
  const parts = node.textContent.split(/(`[^`\n]+`)/);
  if (parts.length > 1) {
    node.replaceChildren(...parts.map((part, index) => index % 2 ? element("code", part.slice(1, -1), "inline-code") : part));
  }
  return node;
}

function address(section, id) {
  return `#${section}${id == null ? "" : `/${encodeURIComponent(id)}`}`;
}

function checkId(binding) {
  switch (binding?.kind) {
    case "pattern": return `rule:${binding.ruleId}`;
    case "rule-pack": return `pack:${binding.packId}/${binding.ruleId}`;
    case "skill": return `skill:${binding.aspect}:${binding.proposalId}`;
    case "check": return `check:${binding.checkId}`;
  }
}

const invariants = new Map(data.invariants.map((entry) => [entry.candidate.id, {
  ...entry.candidate, revision: entry.revision, status: entry.status,
  currentCheck: checkId(entry.candidate.binding),
  acceptance: entry.acceptance, action: entry.action,
}]));
for (const verdict of run?.verdicts ?? []) {
  const item = invariants.get(verdict.id) ?? { id: verdict.id, title: verdict.id };
  invariants.set(verdict.id, { ...item, verdict });
}

const rules = new Map();
function addRule(id, fields = {}) {
  if (!id) return;
  const separator = id.startsWith("pack:") ? "/" : ":";
  const title = id.slice(id.indexOf(separator) + 1);
  const type = id.startsWith("skill:") ? "Reviewer skill" : id.startsWith("check:") ? "External check" : "Rule";
  const previous = rules.get(id) ?? { id, title, category: type };
  const updated = { ...previous };
  for (const [key, value] of Object.entries(fields)) {
    if (value != null) updated[key] = value;
  }
  rules.set(id, updated);
}

for (const item of invariants.values()) {
  addRule(item.currentCheck);
  addRule(item.verdict?.check);
}
for (const check of data.checks) {
  addRule(checkId(check.binding), check);
}

const findings = [...(run?.findings ?? []), ...(run?.suppressed ?? []).map(({ finding, reason }) => ({ ...finding, suppression: reason }))];
for (const finding of findings) {
  const pack = finding.meta?.rulePackId;
  const rule = finding.source.ruleId;
  if (rule) {
    finding.check = pack ? `pack:${pack}/${rule}` : `rule:${rule}`;
    const category = rules.get(finding.check)?.category;
    addRule(finding.check, { tool: finding.source.tool, category: category && category !== "Rule" ? category : finding.category });
  }
}

const groups = {
  findings: { title: "Findings", entries: findings, status: (item) => item.suppression ? "suppressed" : item.severity },
  invariants: { title: "Invariants", entries: [...invariants.values()], status: (item) => item.verdict?.verdict ?? item.acceptance?.status ?? item.status },
  rules: { title: "Rules and checks", entries: [...rules.values()].sort((a, b) => a.title.localeCompare(b.title)), status: (item) => item.status ?? "referenced" },
};
const start = run ? "findings" : "invariants";
const sections = Object.keys(groups).filter((key) => run || key === start || groups[key].entries.length > 0);
const filters = new Map();
let currentSection;

function readAddress() {
  const [section, encoded] = location.hash.slice(1).split("/");
  if (!sections.includes(section)) return [start];
  try { return [section, encoded ? decodeURIComponent(encoded) : undefined]; }
  catch { return [section]; }
}

function section(label) {
  const node = element("section", null, "block");
  node.append(element("h3", label));
  $("detail").append(node);
  return node;
}

function facts(container, rows) {
  const list = element("dl", null, "facts");
  for (const [label, value] of rows) {
    if (value == null || value === "") continue;
    const term = element("dd");
    term.append(value instanceof Node ? value : String(value));
    list.append(element("dt", label), term);
  }
  if (list.childElementCount) container.append(list);
}

function list(container, nodes) {
  if (!nodes.length) return;
  const items = element("ul", null, "links");
  for (const node of nodes) {
    const row = element("li");
    row.append(node);
    items.append(row);
  }
  container.append(items);
}

function tag(value) {
  const classes = new Map([
    ["not-satisfied", "bad"], ["blocker", "bad"], ["high", "bad"],
    ["satisfied", "good"], ["accepted", "good"], ["changed", "caution"], ["unverified", "caution"], ["shadow", "caution"],
  ]);
  return element("span", value?.replaceAll("-", " "), `tag ${classes.get(value) ?? ""}`);
}

function ruleLink(id) {
  return id ? link(rules.get(id).title, address("rules", id)) : null;
}

function sourceLink(source) {
  try {
    const url = new URL(source.url);
    if (url.protocol === "https:" || url.protocol === "http:") return link(source.label, url.href);
  } catch { /* Keep the recorded label when it has no usable URL. */ }
  return element("span", source.label);
}

function showInvariant(item) {
  if (item.rule) $("detail").append(inlineCode(element("p", item.rule, "statement")));
  const conditions = item.conditions;
  if (conditions) {
    facts(section("Conditions"), [
      ["Paths", conditions.paths?.join(", ") || "Any"],
      ["Exclusions", conditions.excludePaths?.join(", ")],
      ["Languages", conditions.languages?.join(", ") || "Any"],
      ["Scope", conditions.inferred ? "Inferred from the source" : null],
      ["Applicability", item.applicability],
    ]);
  }
  if (item.reason || item.sources?.length) {
    const provenance = section("Provenance");
    if (item.reason) provenance.append(element("p", item.reason));
    list(provenance, (item.sources ?? []).map(sourceLink));
  }
  if (item.verdict) {
    const verdict = item.verdict;
    facts(section("Review verdict"), [
      ["Outcome", tag(verdict.verdict)], ["Checked commit", run.commits?.head || "Unavailable"],
      ["Lifecycle at review", verdict.lifecycle], ["Recorded check", ruleLink(verdict.check)],
      ["Recorded source revision", verdict.sourceRevision], ["Rule digest", verdict.ruleDigest],
      ["Evidence", verdict.evidence],
    ]);
  }
  const drafts = [...rules.values()].filter((rule) => rule.evidence?.invariantId === item.id);
  if (item.verification || item.currentCheck || drafts.length) {
    const verification = section("Verification");
    facts(verification, [["Status at export", item.status], ["Current check", ruleLink(item.currentCheck)],
      ["Method", item.verification?.kind], ["Details", item.verification?.detail], ["Catalog revision", item.revision]]);
    list(verification, drafts.filter((rule) => rule.id !== item.currentCheck).map((rule) => ruleLink(rule.id)));
  }
  if (item.acceptance) {
    const acceptance = section("Invariant acceptance");
    facts(acceptance, [["Status", tag(item.acceptance.status)], ["Accepted at", item.acceptance.acceptedAt], ["Version", element("code", item.acceptance.version)]]);
    if (item.action) {
      const message = item.acceptance.status === "changed"
        ? "The requirement changed since acceptance. Review this version before accepting it."
        : "Record acceptance of this wording, scope, and provenance. Check activation is managed separately.";
      actionButton(acceptance, item.action, "Accept invariant", message);
    }
  }
}

function where(finding) {
  return `${finding.location.path}:${finding.location.range.startLine}`;
}

function showFinding(item) {
  $("detail").append(inlineCode(element("p", item.message, "statement")));
  const source = section("Location and check");
  facts(source, [["Location", element("code", where(item))], ["Side", item.location.side],
    ["Tool", item.source.tool], ["Specialist", item.source.aspect], ["Rule", ruleLink(item.check)],
    ["Suppressed", typeof item.suppression === "string" ? item.suppression : item.suppression ? JSON.stringify(item.suppression) : null]]);
  if (item.location.snippet) source.append(element("pre", item.location.snippet));
  list(source, (item.relatedLocations ?? []).map((location) => element("code", where({ location }))));
  const suggested = item.meta?.ruleDraft;
  if (suggested && !item.suppression) {
    const panel = section("Could be a fixed rule");
    panel.append(element("p", `${suggested.source ? `This rule is from an earlier suggestion in ${suggested.source}.` : "A model drafted this rule."} It matches this code, and no longer does with ${suggested.fix ? (suggested.source ? "the fix that was saved with it" : "a fix that the model wrote to test it") : "the suggested fix"}. It isn't used until you add it. Read it first, then save it with the command.`), element("pre", suggested.yaml));
    if (suggested.fix) panel.append(element("p", suggested.source ? "The fix that was saved with it:" : "The fix that the model wrote:"), element("pre", suggested.fix));
    if (Number.isInteger(suggested.otherPlaces)) panel.append(element("p", `Other places in this repository that it matches: ${suggested.otherPlaces}.`));
    approval(panel, `autoreview rules draft ${item.id} --run ${run.id}`);
  }
  const drafts = [...rules.values()].filter((rule) => rule.evidence?.runId === run.id && rule.evidence?.findingId === item.id);
  if (drafts.length) list(section("Rules drafted from this finding"), drafts.map((rule) => ruleLink(rule.id)));
}

function approval(container, command) {
  const box = element("div", null, "approval");
  box.append(element("p", "Run this command in the repository that exported this report."));
  const row = element("div", null, "command-row");
  const input = element("input", null, "command");
  input.value = command;
  input.readOnly = true;
  input.setAttribute("aria-label", "Approval command");
  const button = element("button", "Copy command");
  button.type = "button";
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(command);
      button.textContent = "Copied";
    } catch {
      input.select();
      button.textContent = "Command selected";
    }
  });
  row.append(input, button);
  box.append(row);
  container.append(box);
}

function actionButton(container, action, label, description) {
  const box = element("div", null, "approval");
  const button = element("button", label);
  button.type = "button";
  const status = element("p");
  status.setAttribute("role", "status");
  button.addEventListener("click", async () => {
    button.disabled = true;
    status.textContent = "Saving…";
    try {
      const response = await fetch(`approve/${action}`, { method: "POST" });
      if (!response.ok) {
        status.textContent = await response.text();
        return;
      }
      location.reload();
    } catch {
      status.textContent = "Could not reach the local review session. Refresh to check the current state.";
    } finally {
      button.disabled = false;
    }
  });
  const row = element("div", null, "command-row");
  row.append(button, status);
  box.append(element("p", description), row);
  container.append(box);
}

function showRule(item) {
  const evidence = item.evidence;
  const priorFinding = evidence?.runId === run?.id && findings.find((finding) => finding.id === evidence?.findingId);
  facts(section("Check details"), [
    ["Identifier", element("code", item.id)], ["Status at export", item.status], ["Tool", item.tool], ["Kind", evidence?.ruleKind ?? item.binding?.kind],
    ["Validation", evidence?.validation], ["Reported commit", evidence?.reportedCommit], ["Fixed commit", evidence?.fixedCommit],
    ["Source run", evidence?.runId], ["Source finding", priorFinding ? link(priorFinding.title, address("findings", priorFinding.id)) : evidence?.findingId],
  ]);
  const linked = [...invariants.values()].filter((invariant) => invariant.currentCheck === item.id || invariant.verdict?.check === item.id || invariant.id === evidence?.invariantId);
  if (linked.length) list(section("Linked invariants"), linked.map((invariant) => link(invariant.title, address("invariants", invariant.id))));
  const observed = findings.filter((finding) => finding.check === item.id);
  if (observed.length) list(section("Findings in this run"), observed.map((finding) => link(`${finding.title} · ${where(finding)}`, address("findings", finding.id))));
  if (item.definition) {
    const details = element("details");
    details.append(element("summary", "View definition from this checkout"), element("pre", item.definition));
    section("Definition").append(details);
  }
  if (item.action || item.approval) {
    const skill = item.binding.kind === "skill";
    const panel = section(skill ? "Reviewer skill approval" : "Rule approval");
    if (item.action) actionButton(panel, item.action, skill ? "Apply skill" : "Approve for shadow mode", skill
      ? "Apply the proposed instruction to this repository's reviewer skill."
      : "Stage the rule in shadow mode to collect evidence before promotion.");
    else approval(panel, item.approval);
  }
}

function selectOptions(select, values, label, selected) {
  select.replaceChildren(new Option(label, ""), ...values.map((value) => new Option(value.replaceAll("-", " "), value)));
  select.value = selected;
}

const renderDetail = { findings: showFinding, invariants: showInvariant, rules: showRule };
function filteredEntries(group, search, category, status) {
  const term = search.trim().toLowerCase();
  return group.entries.filter((item) => {
    const values = [item.id, item.title, item.category, item.rule, item.location?.path, ...(item.conditions?.paths ?? []), ...(item.conditions?.languages ?? [])];
    return (!category || category === item.category) && (!status || status === group.status(item))
      && values.some((value) => value?.toLowerCase().includes(term));
  });
}

function revealSelection(items) {
  const selected = items.querySelector("[aria-current]");
  if (!selected) return;
  const frame = items.getBoundingClientRect();
  const row = selected.getBoundingClientRect();
  if (row.top < frame.top || row.bottom > Math.min(frame.bottom, window.innerHeight)) {
    items.scrollTop += row.top - frame.top;
  }
}

function update(filterChanged = false) {
  const [key, id] = readAddress();
  const group = groups[key];
  if (currentSection !== key) {
    const [search = "", category = "", status = ""] = filters.get(key) ?? [];
    $("search").value = search;
    $("search-kind").textContent = group.title.toLowerCase();
    selectOptions($("category"), [...new Set(group.entries.map((item) => item.category).filter(Boolean))].sort(), "All categories", category);
    selectOptions($("status"), [...new Set(group.entries.map(group.status).filter(Boolean))].sort(), "All statuses", status);
    currentSection = key;
  }
  const [search, category, status] = [$("search").value, $("category").value, $("status").value];
  filters.set(key, [search, category, status]);
  let visible = filteredEntries(group, search, category, status);
  let item = id ? group.entries.find((entry) => entry.id === id) : visible[0];
  if (id && filterChanged && !visible.includes(item)) {
    history.replaceState(history.state, "", address(key));
    item = visible[0];
  } else if (item && !visible.includes(item)) {
    // A direct link takes precedence over filters left in another section.
    for (const input of [$("search"), $("category"), $("status")]) input.value = "";
    filters.delete(key);
    visible = group.entries;
  }
  $("results").textContent = `${visible.length} of ${group.entries.length}`;
  $("sections").querySelectorAll("a").forEach((node) => {
    if (node.hash === address(key)) node.setAttribute("aria-current", "page");
    else node.removeAttribute("aria-current");
  });
  const items = $("items");
  items.replaceChildren(...visible.map((row) => {
    const entry = element("li");
    const target = inlineCode(link(row.title, address(key, row.id)));
    target.append(element("div", [group.status(row)?.replaceAll("-", " "), row.category].filter(Boolean).join(" · "), "item-meta"));
    if (row.id === item?.id) target.setAttribute("aria-current", "true");
    entry.append(target);
    return entry;
  }));
  revealSelection(items);
  $("detail").replaceChildren();
  if (!item) {
    $("detail").append(element("h2", id && !filterChanged ? "Item unavailable" : `No ${group.title.toLowerCase()} match`));
    return;
  }
  const trail = element("div", null, "trail");
  trail.append(link(group.title, address(key)));
  const index = visible.indexOf(item);
  const steps = element("div");
  if (index > 0) steps.append(link("Previous", address(key, visible[index - 1].id)));
  if (index >= 0 && index + 1 < visible.length) steps.append(link("Next", address(key, visible[index + 1].id)));
  trail.append(steps);
  const title = inlineCode(element("h2", item.title));
  title.tabIndex = -1;
  const tags = element("div", null, "tags");
  for (const value of [group.status(item), item.category].filter(Boolean)) tags.append(tag(value));
  $("detail").append(trail, title, tags);
  renderDetail[key](item);
}

$("title").textContent = run ? "Review report" : "Invariant catalog";
if (run) {
  $("context").textContent = `Run ${run.id} · ${run.baseRef} → ${run.headRef}${run.commits ? ` · ${run.commits.head}` : ""}`;
  const findingCount = run.findings.length;
  const violationCount = run.verdicts.filter((item) => item.verdict === "not-satisfied").length;
  for (const label of [run.gate && (run.gate.passed ? "Gate passed" : "Gate failed"), `${findingCount} finding${findingCount === 1 ? "" : "s"}`, `${violationCount} invariant violation${violationCount === 1 ? "" : "s"}`].filter(Boolean)) {
    $("summary").append(element("div", label));
  }
}
for (const key of sections) {
  const group = groups[key];
  const tab = link(group.title, address(key));
  tab.append(element("span", group.entries.length, "count"));
  $("sections").append(tab);
}
const coverage = [...data.coverage, ...(run?.gate?.failedConditions ?? []), ...(run?.warnings ?? []),
  ...(run?.coverage ?? []).map((issue) => `${issue.analyzer} · ${issue.reason} · ${issue.detail}`)];
if (coverage.length) {
  $("coverage").hidden = false;
  if (!run) $("coverage").querySelector("summary").textContent = "Discovery coverage";
  list($("coverage-body"), coverage.map((message) => element("span", message)));
}
$("search").addEventListener("input", () => update(true));
$("status").addEventListener("change", () => update(true));
$("category").addEventListener("change", () => update(true));
window.addEventListener("hashchange", () => {
  update();
  if (readAddress()[1]) $("detail").querySelector("h2")?.focus();
});
update();
