// Regenerates the typed-choice conformance fixtures from the pinned adapters' own form builders.
//
//   bun extensions/executor/scripts/generate-choice-fixtures.ts <claude-agent-acp checkout> <codex-acp checkout> <out dir>
//
// Each checkout must be at the revision fixtures/pins.json names, with its npm dependencies installed
// (`npm ci --ignore-scripts`). The script refuses any other package version. Every fixture is the exact
// `elicitation/create` params the adapter sends; nothing is hand-written.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [claudeRoot, codexRoot, out] = process.argv.slice(2);
if (!claudeRoot || !codexRoot || !out) {
  console.error("usage: generate-choice-fixtures.ts <claude checkout> <codex checkout> <out dir>");
  process.exit(2);
}
const version = (root: string) => JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version;
if (version(claudeRoot) !== "0.108.0" || version(codexRoot) !== "2.7.0") {
  console.error(`unexpected adapter versions: claude ${version(claudeRoot)}, codex ${version(codexRoot)}`);
  process.exit(1);
}
const { askUserQuestionsToCreateRequest } = await import(join(claudeRoot, "src/elicitation.ts"));
const { buildUserInputSchema } = await import(join(codexRoot, "src/CodexElicitationHandler.ts"));

// The capabilities this executor advertises with `typed_choices` on: form mode, no AIR extension.
const capabilities = { elicitation: { form: {} } };
const option = (label: string, description?: string) => ({ label, description: description ?? "" });
const claudeQuestion = (n: number, multiSelect = false) => ({
  question: `Question ${n}?`,
  header: `Q${n}`,
  multiSelect,
  options: [option(`Alpha ${n}`, "first"), option(`Beta ${n}`), option(`Gamma ${n}`)],
});
const claude = (questions: unknown[]) => askUserQuestionsToCreateRequest(questions, "native-session", "tool-ask");

const codexQuestion = (n: number, extra: Record<string, unknown> = {}) => ({
  id: `q${n}`,
  header: `Q${n}`,
  question: `Codex question ${n}?`,
  isOther: false,
  isSecret: false,
  options: [option(`Alpha ${n}`, "first"), option(`Beta ${n}`)],
  ...extra,
});
// buildUserInputRequest's envelope (not exported at the pin), around the exported schema builder.
const codex = (questions: unknown[]) => ({
  sessionId: "native-session",
  toolCallId: "item-ask",
  mode: "form",
  message: "Codex needs your input to continue.",
  requestedSchema: buildUserInputSchema(questions, capabilities, true),
  _meta: { codex: { autoResolutionMs: null } },
});

const write = (name: string, source: string, cases: Record<string, unknown>) => {
  writeFileSync(
    join(out, name),
    JSON.stringify({ source, generator: "extensions/executor/scripts/generate-choice-fixtures.ts", cases }, null, 2) + "\n",
  );
};

write("claude-acp-0.108.0-ask-user-question.json", "claude-agent-acp 0.108.0 askUserQuestionsToCreateRequest", {
  one_question: claude([claudeQuestion(1)]),
  four_questions: claude([1, 2, 3, 4].map((n) => claudeQuestion(n))),
  multi_select: claude([claudeQuestion(1, true)]),
  five_questions: claude([1, 2, 3, 4, 5].map((n) => claudeQuestion(n))),
});
write("codex-acp-2.7.0-request-user-input.json", "codex-acp 2.7.0 buildUserInputSchema", {
  one_question: codex([codexQuestion(1)]),
  four_questions: codex([1, 2, 3, 4].map((n) => codexQuestion(n))),
  is_other: codex([codexQuestion(1, { isOther: true })]),
  required_free_text: codex([codexQuestion(1, { options: null })]),
  secret: codex([codexQuestion(1, { options: null, isSecret: true })]),
  five_questions: codex([1, 2, 3, 4, 5].map((n) => codexQuestion(n))),
});
