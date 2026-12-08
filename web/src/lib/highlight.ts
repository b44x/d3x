// Tiny, dependency-free syntax highlighter for XML (manifests) and Java/Kotlin (JADX output).

export type TokenKind =
  | "plain"
  | "comment"
  | "string"
  | "keyword"
  | "type"
  | "number"
  | "annotation"
  | "tag"
  | "attr"
  | "punct"
  | "namespace";

export interface Token {
  kind: TokenKind;
  text: string;
}

export const TOKEN_CLASS: Record<TokenKind, string> = {
  plain: "text-zinc-300",
  comment: "text-zinc-500 italic",
  string: "text-emerald-300",
  keyword: "text-violet-300",
  type: "text-cyan-300",
  number: "text-amber-300",
  annotation: "text-amber-200",
  tag: "text-rose-300",
  attr: "text-sky-300",
  punct: "text-zinc-500",
  namespace: "text-zinc-500",
};

const JAVA_KEYWORDS = new Set(
  (
    "abstract assert boolean break byte case catch char class const continue default do double else enum extends " +
    "final finally float for goto if implements import instanceof int interface long native new package private " +
    "protected public return short static strictfp super switch synchronized this throw throws transient try void " +
    "volatile while true false null var val fun object companion when is in override open data sealed lateinit " +
    "internal suspend inline reified by init"
  ).split(" "),
);

type Rule = [TokenKind, RegExp];

const JAVA_RULES: Rule[] = [
  ["comment", /^\/\/.*/],
  ["comment", /^\/\*[\s\S]*?(\*\/|$)/],
  ["string", /^"(?:[^"\\]|\\.)*"?/],
  ["string", /^'(?:[^'\\]|\\.)*'?/],
  ["annotation", /^@[A-Za-z_][\w.]*/],
  ["number", /^(?:0x[\da-fA-F_]+|\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?)[lLfFdD]?\b/],
  ["plain", /^[A-Za-z_$][\w$]*/],
  ["punct", /^[{}()[\];,.<>=!+\-*/%&|^~?:]+/],
  ["plain", /^\s+/],
];

const XML_RULES: Rule[] = [
  ["comment", /^<!--[\s\S]*?(-->|$)/],
  ["tag", /^<\/?[\w:.-]+/],
  ["punct", /^\/?>/],
  ["namespace", /^xmlns(?::[\w-]+)?(?==)/],
  ["attr", /^[\w:.-]+(?==)/],
  ["punct", /^=/],
  ["string", /^"[^"]*"?/],
  ["plain", /^[^<"=\s>]+/],
  ["plain", /^\s+/],
];

function tokenizeLine(line: string, rules: Rule[], lang: "java" | "xml", state: { inComment: boolean }): Token[] {
  const out: Token[] = [];
  let rest = line;

  const close = lang === "xml" ? "-->" : "*/";
  if (state.inComment) {
    const idx = rest.indexOf(close);
    if (idx === -1) return [{ kind: "comment", text: rest }];
    out.push({ kind: "comment", text: rest.slice(0, idx + close.length) });
    rest = rest.slice(idx + close.length);
    state.inComment = false;
  }

  while (rest.length) {
    let matched = false;
    for (const [kind, re] of rules) {
      const m = re.exec(rest);
      if (!m || !m[0]) continue;
      let k = kind;
      const text = m[0];
      if (lang === "java" && kind === "plain" && /^[A-Za-z_$]/.test(text)) {
        if (JAVA_KEYWORDS.has(text)) k = "keyword";
        else if (/^[A-Z]/.test(text)) k = "type";
      }
      if (kind === "comment" && !text.endsWith(close) && (text.startsWith("/*") || text.startsWith("<!--"))) {
        state.inComment = true;
      }
      out.push({ kind: k, text });
      rest = rest.slice(text.length);
      matched = true;
      break;
    }
    if (!matched) {
      out.push({ kind: "plain", text: rest[0]! });
      rest = rest.slice(1);
    }
  }
  return out;
}

export function highlight(code: string, language: string): Token[][] {
  const lang = language === "xml" ? "xml" : language === "java" || language === "kotlin" ? "java" : null;
  const lines = code.replace(/\r\n?/g, "\n").split("\n");
  if (!lang) return lines.map((l) => [{ kind: "plain", text: l }]);
  const rules = lang === "xml" ? XML_RULES : JAVA_RULES;
  const state = { inComment: false };
  return lines.map((l) => tokenizeLine(l, rules, lang, state));
}
