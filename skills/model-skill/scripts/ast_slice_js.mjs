import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);
const METHOD_PROPS = new Set(["get", "post", "put", "patch", "delete", "request", "postForm", "putForm", "patchForm"]);
const STATIC_EXT_RE = /\.(png|jpg|jpeg|gif|svg|webp|ico|css|scss|less|woff2?|ttf|eot|mp4|mp3|map)(\?|$)/i;
const GUARD_KEY_RE = /(disabled|permission|can[A-Z_]|hasRole|hasCapability|isAdmin|isOwner|isSuper|execute|editable|readonly|allow|authorize|role|visibility|maildisplay|shared)/;
const STATE_PROP_RE = /^(status|state|type|mode|phase|stage|active|enabled|disabled|finished|completed|pending|approved|maildisplay|operation|resume|visibility|archived|draft)$/i;

async function loadBabelParser() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, "..", "..", "..", "js-analysis", "package.json"),
    path.resolve(here, "..", "..", "..", "..", "BACPen", "js-analysis", "package.json"),
    path.resolve(process.cwd(), "BACPen", "js-analysis", "package.json"),
    path.resolve(process.cwd(), "engine", "js-analysis", "package.json"),
    path.resolve(process.cwd(), "package.json"),
  ];
  for (const pkgPath of candidates) {
    if (!fs.existsSync(pkgPath)) continue;
    try {
      const req = createRequire(pkgPath);
      const resolved = req.resolve("@babel/parser");
      const mod = await import(pathToFileURL(resolved).href);
      const parser = mod && mod.parse ? mod : mod && mod.default;
      if (parser && typeof parser.parse === "function") return parser;
    } catch {
    }
  }
  try {
    const mod = await import("@babel/parser");
    const parser = mod && mod.parse ? mod : mod && mod.default;
    if (parser && typeof parser.parse === "function") return parser;
  } catch {
  }
  return null;
}

function prettifySnippet(raw, maxLen = 1400) {
  if (!raw) return "";
  let out = "";
  let indent = 0;
  let inStr = null;
  let escaped = false;
  const compact = raw.replace(/\s+/g, " ").trim();
  for (let i = 0; i < compact.length; i += 1) {
    const ch = compact[i];
    if (inStr) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === inStr) {
        inStr = null;
      }
      if (out.length >= maxLen) break;
      continue;
    }
    if (ch === "\"" || ch === "'" || ch === "`") {
      inStr = ch;
      out += ch;
      continue;
    }
    if (ch === "{") {
      indent = Math.min(indent + 1, 6);
      out += " {\n" + "  ".repeat(indent);
    } else if (ch === "}") {
      indent = Math.max(indent - 1, 0);
      out += "\n" + "  ".repeat(indent) + "}";
    } else if (ch === ";") {
      out += ";\n" + "  ".repeat(indent);
    } else {
      out += ch;
    }
    if (out.length >= maxLen) break;
  }
  return out.replace(/\n\s*\n+/g, "\n").trim().slice(0, maxLen);
}

function exprPlaceholder(node, code) {
  if (!node) return "id";
  if (node.type === "Identifier") {
    return node.name.length <= 2 ? "id" : node.name;
  }
  if (node.type === "MemberExpression" || node.type === "OptionalMemberExpression") {
    const parts = [];
    let cur = node;
    let guard = 0;
    while (cur && guard < 4) {
      guard += 1;
      if (cur.property && cur.property.type === "Identifier") {
        if (cur.property.name !== "value") parts.unshift(cur.property.name);
      } else if (cur.property && cur.property.type === "StringLiteral") {
        parts.unshift(cur.property.value);
      }
      cur = cur.object;
    }
    if (parts.length > 0) return parts.slice(-2).join("_");
  }
  const raw = code.slice(node.start || 0, node.end || 0).replace(/[^A-Za-z0-9_]/g, "");
  return raw && raw.length > 2 && raw.length <= 24 ? raw : "id";
}

function extractUrlString(node, code, constMap) {
  if (!node) return null;
  if (node.type === "StringLiteral") {
    return node.value;
  }
  if (node.type === "Identifier" && constMap && constMap.has(node.name)) {
    const entry = constMap.get(node.name);
    if (typeof entry.literalValue === "string") return entry.literalValue;
  }
  if (node.type === "TemplateLiteral") {
    let built = "";
    for (let i = 0; i < node.quasis.length; i += 1) {
      built += node.quasis[i].value.cooked ?? node.quasis[i].value.raw ?? "";
      if (i < node.expressions.length) {
        built += `{${exprPlaceholder(node.expressions[i], code)}}`;
      }
    }
    return built;
  }
  if (node.type === "BinaryExpression" && node.operator === "+") {
    const left = extractUrlString(node.left, code, constMap);
    const right = extractUrlString(node.right, code, constMap);
    if (left !== null && right !== null) return left + right;
    if (left !== null && left.startsWith("/")) return `${left}{${exprPlaceholder(node.right, code)}}`;
  }
  if (node.type === "CallExpression" && node.callee) {
    const prop = node.callee.property;
    if (prop && prop.type === "Identifier" && prop.name === "concat" && node.callee.object) {
      const base = extractUrlString(node.callee.object, code, constMap);
      if (base !== null) {
        const suffix = (node.arguments || []).map((arg) => {
          const lit = extractUrlString(arg, code, constMap);
          return lit !== null ? lit : `{${exprPlaceholder(arg, code)}}`;
        }).join("");
        return base + suffix;
      }
    }
  }
  return null;
}

function looksLikeApiPath(rawUrl, explicitHttpCall) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  let trimmed = rawUrl.trim();
  if (!trimmed) return false;
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      trimmed = parsed.pathname + parsed.search;
    } catch {
      return false;
    }
  }
  if (!trimmed.startsWith("/")) return false;
  if (trimmed === "/" || trimmed.startsWith("//")) return false;
  if (STATIC_EXT_RE.test(trimmed)) return false;
  if (/^\/(assets|static|img|images|fonts|favicon|node_modules)\b/i.test(trimmed)) return false;
  if (explicitHttpCall) return true;
  if (/^\/(api|rest|graphql|v1|v2|v3|v4|portal|admin|interface|lib\/ajax|storefront|backend|oauth)\b/i.test(trimmed)) {
    return true;
  }
  return false;
}

function normalizeEndpointPath(rawUrl) {
  let clean = rawUrl.trim();
  if (/^https?:\/\//i.test(clean)) {
    try {
      const u = new URL(clean);
      clean = u.pathname + u.search;
    } catch {
    }
  }
  clean = clean.replace(/\/+/g, "/");
  clean = clean.replace(/:([A-Za-z_][A-Za-z0-9_]*)/g, "{$1}");
  return clean;
}

function guessEntity(pathTemplate) {
  const withoutQuery = pathTemplate.split("?")[0];
  const segments = withoutQuery
    .split("/")
    .filter((seg) => seg && !seg.startsWith("{") && !/^(api|rest|v1|v2|v3|v4|portal|patient|lib|ajax|service\.php|admin|interface|storefront|default)$/i.test(seg));
  if (segments.length === 0) return "Resource";
  for (let i = segments.length - 1; i >= 0; i -= 1) {
    const seg = segments[i];
    if (!/^(stop|run|cancel|delete|archive|restore|enable|disable|activate|deactivate|submit|approve|revoke|retry|read|list|search|export|backup)$/i.test(seg)) {
      return seg.replace(/[-_]+(.)/g, (_, c) => c.toUpperCase()).replace(/^(.)/, (_, c) => c.toUpperCase());
    }
  }
  return segments[0];
}

function collectNodeFacts(rootNode, code) {
  const identifiers = new Set();
  const stateConditions = new Set();
  const guardExpressions = new Set();
  const objectKeys = new Set();
  const stringConstants = new Set();

  function walk(node) {
    if (!node || typeof node !== "object") return;
    if (node.type === "Identifier") {
      identifiers.add(node.name);
    } else if (node.type === "StringLiteral") {
      if (node.value && node.value.length >= 2 && node.value.length <= 64 && !node.value.includes(" ")) {
        stringConstants.add(node.value);
      }
    } else if (node.type === "ObjectProperty") {
      const keyName = node.key && (node.key.name || node.key.value);
      if (keyName) {
        objectKeys.add(String(keyName));
        if (GUARD_KEY_RE.test(String(keyName))) {
          guardExpressions.add(code.slice(node.start, Math.min(node.end, node.start + 180)).replace(/\s+/g, " ").trim());
        }
        if (STATE_PROP_RE.test(String(keyName))) {
          stateConditions.add(code.slice(node.start, Math.min(node.end, node.start + 180)).replace(/\s+/g, " ").trim());
        }
      }
    } else if (node.type === "BinaryExpression" && ["===", "==", "!==", "!="].includes(node.operator)) {
      const snippet = code.slice(node.start, Math.min(node.end, node.start + 200)).replace(/\s+/g, " ").trim();
      if (/\.(status|state|type|mode|role|active|finished|disabled|operation|maildisplay)\b/.test(snippet) || /n8n-nodes|admin|owner|waiting|running|canceled|completed/.test(snippet)) {
        stateConditions.add(snippet);
      }
    } else if (node.type === "CallExpression" && node.callee && node.callee.property && node.callee.property.name === "includes") {
      const snippet = code.slice(node.start, Math.min(node.end, node.start + 200)).replace(/\s+/g, " ").trim();
      if (snippet.length <= 200) {
        stateConditions.add(snippet);
      }
    } else if (node.type === "MemberExpression" || node.type === "OptionalMemberExpression") {
      const propName = node.property && (node.property.name || node.property.value);
      if (propName && GUARD_KEY_RE.test(String(propName))) {
        guardExpressions.add(code.slice(node.start, Math.min(node.end, node.start + 140)).replace(/\s+/g, " ").trim());
      }
    }

    for (const key of Object.keys(node)) {
      if (key === "loc" || key === "start" || key === "end" || key === "leadingComments" || key === "trailingComments") continue;
      const val = node[key];
      if (Array.isArray(val)) {
        for (const child of val) {
          if (child && typeof child.type === "string") walk(child);
        }
      } else if (val && typeof val.type === "string") {
        walk(val);
      }
    }
  }

  walk(rootNode);
  return {
    identifiers: [...identifiers],
    stateConditions: [...stateConditions].slice(0, 12),
    guardExpressions: [...guardExpressions].slice(0, 10),
    objectKeys: [...objectKeys].slice(0, 25),
    stringConstants: [...stringConstants].slice(0, 20),
  };
}

function extractNeighborhoodCues(code, centerPos, radius = 3200) {
  const start = Math.max(0, centerPos - radius);
  const end = Math.min(code.length, centerPos + radius);
  const win = code.slice(start, end);
  const guards = [];
  const states = [];

  const guardPatterns = [
    /disabled\s*:\s*![A-Za-z0-9_$.?]+/g,
    /!([A-Za-z0-9_$]+\.)*(permissions|workflowPermissions|projectPermissions|can[A-Z][A-Za-z0-9_]*|isAdmin|isOwner|hasPermission)[A-Za-z0-9_$.]*/g,
    /\["(waiting|running|active|draft|pending|completed|canceled|error)"[^\]]*\]\.includes\([^)]+\)/g,
    /[A-Za-z0-9_$.?]+\.(type|status|state|operation|maildisplay|active)\s*===\s*"[^"]{1,64}"/g,
  ];

  for (const pat of guardPatterns.slice(0, 2)) {
    let m;
    while ((m = pat.exec(win)) !== null) {
      guards.push(m[0].replace(/\s+/g, " ").trim());
      if (guards.length >= 8) break;
    }
  }
  for (const pat of guardPatterns.slice(2)) {
    let m;
    while ((m = pat.exec(win)) !== null) {
      states.push(m[0].replace(/\s+/g, " ").trim());
      if (states.length >= 10) break;
    }
  }
  return { guards, states };
}

function detectBasePrefixes(code) {
  const prefixes = new Set();
  const patterns = [
    /restEndpoint\s*[:=]\s*["']\/?([A-Za-z0-9_/-]+)["']/g,
    /baseURL\s*[:=]\s*["'](\/[A-Za-z0-9_/-]+)["']/g,
    /apiRoot\s*[:=]\s*["'](\/[A-Za-z0-9_/-]+)["']/g,
  ];
  for (const pat of patterns) {
    let m;
    while ((m = pat.exec(code)) !== null) {
      const val = m[1].startsWith("/") ? m[1] : `/${m[1]}`;
      if (val.length <= 32) prefixes.add(val.replace(/\/+$/, ""));
    }
  }
  return [...prefixes];
}

function analyzeJsWithAst(code, sourceName, parser) {
  const ast = parser.parse(code, {
    sourceType: "unambiguous",
    errorRecovery: true,
    plugins: [
      "jsx",
      "typescript",
      "decorators-legacy",
      "classProperties",
      "optionalChaining",
      "nullishCoalescingOperator",
      "dynamicImport",
    ],
  });

  const basePrefixes = detectBasePrefixes(code);
  const constMap = new Map();
  const helperDecls = new Map();

  function indexDeclarations(node) {
    if (!node || typeof node !== "object") return;
    if (node.type === "VariableDeclarator" && node.id && node.id.type === "Identifier" && node.init) {
      const name = node.id.name;
      if (node.init.type === "StringLiteral") {
        constMap.set(name, { literalValue: node.init.value, start: node.start, end: node.end });
      }
      const len = (node.end || 0) - (node.start || 0);
      if (len > 0 && len <= 700) {
        const text = code.slice(node.start, node.end);
        if (/\.(type|status|state|operation|execute|permissions|active|finished|maildisplay)\b/.test(text) || /n8n-nodes|waiting|running|canceled/.test(text)) {
          helperDecls.set(name, text.replace(/\s+/g, " ").trim());
        }
      }
    } else if (node.type === "FunctionDeclaration" && node.id && node.id.name) {
      const len = (node.end || 0) - (node.start || 0);
      if (len > 0 && len <= 700) {
        const text = code.slice(node.start, node.end);
        if (/\.(type|status|state|operation|execute|permissions|active|finished)\b/.test(text)) {
          helperDecls.set(node.id.name, text.replace(/\s+/g, " ").trim());
        }
      }
    }
    for (const key of Object.keys(node)) {
      if (key === "loc" || key === "start" || key === "end") continue;
      const val = node[key];
      if (Array.isArray(val)) {
        for (const item of val) {
          if (item && typeof item.type === "string") indexDeclarations(item);
        }
      } else if (val && typeof val.type === "string") {
        indexDeclarations(val);
      }
    }
  }

  indexDeclarations(ast.program);

  const rawHits = [];

  function findEnclosingScope(ancestors, callNode) {
    for (let i = ancestors.length - 1; i >= 0; i -= 1) {
      const anc = ancestors[i];
      if (["FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression", "ObjectMethod", "ClassMethod"].includes(anc.type)) {
        const span = (anc.end || 0) - (anc.start || 0);
        if (span <= 2200) return anc;
        break;
      }
    }
    return {
      type: "WindowSlice",
      start: Math.max(0, (callNode.start || 0) - 550),
      end: Math.min(code.length, (callNode.end || 0) + 550),
    };
  }

  function inspectCall(node, ancestors) {
    const args = node.arguments || [];
    let method = null;
    let urlCandidate = null;
    let bodyNode = null;
    let explicitHttp = false;

    if (node.callee) {
      if (node.callee.type === "Identifier" && /^(fetch|axios|request|ajax|makeRestApiRequest)$/i.test(node.callee.name)) {
        explicitHttp = true;
      } else if ((node.callee.type === "MemberExpression" || node.callee.type === "OptionalMemberExpression") && node.callee.property) {
        const propName = node.callee.property.name || node.callee.property.value || "";
        if (METHOD_PROPS.has(String(propName))) {
          explicitHttp = true;
          if (propName.toLowerCase() !== "request") {
            method = String(propName).replace(/Form$/i, "").toUpperCase();
          }
        }
      }
    }

    for (let idx = 0; idx < args.length; idx += 1) {
      const arg = args[idx];
      if (!method && arg && arg.type === "StringLiteral" && HTTP_METHODS.has(arg.value.toUpperCase())) {
        method = arg.value.toUpperCase();
        explicitHttp = true;
        continue;
      }
      if (urlCandidate === null) {
        const extracted = extractUrlString(arg, code, constMap);
        if (extracted && looksLikeApiPath(extracted, explicitHttp)) {
          urlCandidate = extracted;
          if (idx + 1 < args.length) {
            bodyNode = args[idx + 1];
          }
        }
      }
    }

    if (urlCandidate === null && explicitHttp && args.length >= 1 && args[0] && args[0].type === "ObjectExpression") {
      for (const prop of args[0].properties || []) {
        if (prop.type !== "ObjectProperty") continue;
        const k = prop.key && (prop.key.name || prop.key.value);
        if (k === "url" || k === "path" || k === "endpoint") {
          const u = extractUrlString(prop.value, code, constMap);
          if (u) urlCandidate = u;
        } else if (k === "method" && prop.value && prop.value.type === "StringLiteral") {
          method = prop.value.value.toUpperCase();
        } else if (k === "data" || k === "body" || k === "params") {
          bodyNode = prop.value;
        }
      }
    }

    if (!urlCandidate || !looksLikeApiPath(urlCandidate, explicitHttp)) return;
    if (!method) method = bodyNode ? "POST" : "GET";
    if (!HTTP_METHODS.has(method)) method = "GET";

    const scopeNode = findEnclosingScope(ancestors, node);
    const scopeRaw = code.slice(scopeNode.start, scopeNode.end);
    const facts = scopeNode.type !== "WindowSlice" ? collectNodeFacts(scopeNode, code) : {
      identifiers: [],
      stateConditions: [],
      guardExpressions: [],
      objectKeys: [],
      stringConstants: [],
    };
    if (bodyNode && bodyNode.type === "ObjectExpression") {
      const bodyFacts = collectNodeFacts(bodyNode, code);
      for (const k of bodyFacts.objectKeys) facts.objectKeys.push(k);
    }

    const linkedHelpers = [];
    for (const idName of facts.identifiers) {
      if (helperDecls.has(idName)) {
        linkedHelpers.push(`${idName} = ${helperDecls.get(idName)}`);
        if (linkedHelpers.length >= 4) break;
      }
    }

    const neighborhood = extractNeighborhoodCues(code, node.start || 0);
    let normPath = normalizeEndpointPath(urlCandidate);
    const callRaw = code.slice(node.start || 0, Math.min(code.length, (node.end || 0) + 40));
    if (/(restApiContext|makeRestApiRequest)/i.test(callRaw) && !normPath.startsWith("/rest/")) {
      normPath = `/rest${normPath}`;
    }

    let wrapperFnName = null;
    for (let i = ancestors.length - 1; i >= 0; i -= 1) {
      const anc = ancestors[i];
      if (anc.type === "FunctionDeclaration" && anc.id && anc.id.name && anc.id.name.length > 3) {
        wrapperFnName = anc.id.name;
        break;
      }
      if (anc.type === "VariableDeclarator" && anc.id && anc.id.name && anc.id.name.length > 3) {
        wrapperFnName = anc.id.name;
        break;
      }
      if ((anc.type === "ObjectMethod" || anc.type === "ObjectProperty") && anc.key && (anc.key.name || anc.key.value)) {
        const kn = String(anc.key.name || anc.key.value);
        if (kn.length > 3) {
          wrapperFnName = kn;
          break;
        }
      }
    }

    rawHits.push({
      source: sourceName,
      offset: node.start || 0,
      method,
      path_template: normPath,
      wrapper_fn: wrapperFnName,
      inferred_prefixes: basePrefixes,
      entity_guess: guessEntity(normPath),
      body_keys: [...new Set(facts.objectKeys)].slice(0, 20),
      guard_cues: [...new Set([...facts.guardExpressions, ...neighborhood.guards])].slice(0, 8),
      state_cues: [...new Set([...facts.stateConditions, ...neighborhood.states, ...linkedHelpers])].slice(0, 10),
      constants: facts.stringConstants,
      code_slice: prettifySnippet(scopeRaw, 1200),
    });
  }

  function inspectObjectRpc(node, ancestors) {
    let methodName = null;
    let argsPreview = null;
    for (const prop of node.properties || []) {
      if (prop.type !== "ObjectProperty") continue;
      const k = prop.key && (prop.key.name || prop.key.value);
      if (k === "methodname" && prop.value && prop.value.type === "StringLiteral") {
        methodName = prop.value.value;
      } else if (k === "args" && prop.value) {
        argsPreview = code.slice(prop.value.start, Math.min(prop.value.end, prop.value.start + 240)).replace(/\s+/g, " ").trim();
      }
    }
    if (!methodName) return;
    const scopeNode = findEnclosingScope(ancestors, node);
    const scopeRaw = code.slice(scopeNode.start, scopeNode.end);
    const neighborhood = extractNeighborhoodCues(code, node.start || 0);
    rawHits.push({
      source: sourceName,
      offset: node.start || 0,
      method: "POST",
      path_template: `/lib/ajax/service.php?methodname=${methodName}`,
      inferred_prefixes: [],
      entity_guess: methodName.split("_").slice(0, 2).join("_") || "RpcMethod",
      body_keys: argsPreview ? [argsPreview] : ["methodname", "args"],
      guard_cues: neighborhood.guards,
      state_cues: neighborhood.states,
      constants: [methodName],
      code_slice: prettifySnippet(scopeRaw, 1100),
    });
  }

  function traverse(node, ancestors) {
    if (!node || typeof node !== "object") return;
    if (node.type === "CallExpression") {
      inspectCall(node, ancestors);
    } else if (node.type === "ObjectExpression") {
      inspectObjectRpc(node, ancestors);
    }
    ancestors.push(node);
    for (const key of Object.keys(node)) {
      if (key === "loc" || key === "start" || key === "end" || key === "leadingComments" || key === "trailingComments") continue;
      const val = node[key];
      if (Array.isArray(val)) {
        for (const child of val) {
          if (child && typeof child.type === "string") traverse(child, ancestors);
        }
      } else if (val && typeof val.type === "string") {
        traverse(val, ancestors);
      }
    }
    ancestors.pop();
  }

  traverse(ast.program, []);
  return { hits: rawHits, basePrefixes };
}

function analyzeJsFallbackRegex(code, sourceName) {
  const hits = [];
  const basePrefixes = detectBasePrefixes(code);
  const callRe = /(["'])(GET|POST|PUT|PATCH|DELETE)\1\s*,\s*(`[^`]{2,180}`|"\/[^"]{2,180}"|'\/[^']{2,180}')/g;
  let m;
  while ((m = callRe.exec(code)) !== null) {
    const method = m[2].toUpperCase();
    let rawUrl = m[3].slice(1, -1).replace(/\$\{([^}]+)\}/g, "{id}");
    if (!looksLikeApiPath(rawUrl, true)) continue;
    const normPath = normalizeEndpointPath(rawUrl);
    const start = Math.max(0, m.index - 500);
    const end = Math.min(code.length, m.index + 600);
    const neighborhood = extractNeighborhoodCues(code, m.index);
    hits.push({
      source: sourceName,
      offset: m.index,
      method,
      path_template: normPath,
      inferred_prefixes: basePrefixes,
      entity_guess: guessEntity(normPath),
      body_keys: [],
      guard_cues: neighborhood.guards,
      state_cues: neighborhood.states,
      constants: [],
      code_slice: prettifySnippet(code.slice(start, end), 1200),
    });
  }
  return { hits, basePrefixes };
}

function extractHtmlFormsAndScripts(html, sourceName) {
  const formHits = [];
  const inlineScripts = [];
  const htmlPrefixes = [];

  const metaRe = /<meta\b[^>]*\bname\s*=\s*["']([^"']*rest-endpoint[^"']*)["'][^>]*\bcontent\s*=\s*["']([^"']+)["']/gi;
  let mm;
  while ((mm = metaRe.exec(html)) !== null) {
    const rawVal = mm[2].trim();
    try {
      const dec = Buffer.from(rawVal, "base64").toString("utf8").trim();
      if (/^[A-Za-z0-9_/-]{2,24}$/.test(dec)) {
        htmlPrefixes.push(dec.startsWith("/") ? dec : `/${dec}`);
      }
    } catch {
    }
    if (/^\/?[A-Za-z0-9_-]{2,24}$/.test(rawVal)) {
      htmlPrefixes.push(rawVal.startsWith("/") ? rawVal : `/${rawVal}`);
    }
  }

  const scriptRe = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
  let sm;
  while ((sm = scriptRe.exec(html)) !== null) {
    const content = (sm[1] || "").trim();
    if (content.length >= 24) inlineScripts.push(content);
  }

  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let fm;
  while ((fm = formRe.exec(html)) !== null) {
    const attrs = fm[1] || "";
    const inner = fm[2] || "";
    const actionMatch = /\baction\s*=\s*["']([^"']+)["']/i.exec(attrs);
    const methodMatch = /\bmethod\s*=\s*["']([^"']+)["']/i.exec(attrs);
    const action = actionMatch ? actionMatch[1].trim() : sourceName;
    const method = (methodMatch ? methodMatch[1] : "POST").toUpperCase();
    const fields = [];
    const options = [];
    const inputRe = /<(input|select|textarea)\b([^>]*)>/gi;
    let im;
    while ((im = inputRe.exec(inner)) !== null) {
      const nameM = /\bname\s*=\s*["']([^"']+)["']/i.exec(im[2] || "");
      const typeM = /\btype\s*=\s*["']([^"']+)["']/i.exec(im[2] || "");
      if (nameM) {
        fields.push(typeM ? `${nameM[1]}:${typeM[1]}` : nameM[1]);
      }
    }
    const selectBlockRe = /<select\b[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/select>/gi;
    let selM;
    while ((selM = selectBlockRe.exec(inner)) !== null) {
      const selName = selM[1];
      const vals = [];
      const optRe = /<option\b[^>]*\bvalue\s*=\s*["']([^"']*)["'][^>]*>([^<]*)/gi;
      let om;
      while ((om = optRe.exec(selM[2] || "")) !== null) {
        vals.push(`${om[1]}(${om[2].trim().slice(0, 30)})`);
      }
      if (vals.length > 0) options.push(`${selName} in [${vals.slice(0, 8).join(", ")}]`);
    }
    if (fields.length > 0) {
      const normPath = action.startsWith("http") || action.startsWith("/") ? normalizeEndpointPath(action) : `/${action.replace(/^\/+/, "")}`;
      formHits.push({
        source: sourceName,
        offset: fm.index,
        method: HTTP_METHODS.has(method) ? method : "POST",
        path_template: normPath,
        inferred_prefixes: [],
        entity_guess: guessEntity(normPath),
        body_keys: [...new Set(fields)].slice(0, 30),
        guard_cues: [],
        state_cues: options,
        constants: [],
        code_slice: prettifySnippet(fm[0].slice(0, 1200), 1000),
      });
    }
  }
  return { formHits, inlineScripts, htmlPrefixes };
}

function enrichCrossChunkContext(slices, jsSources) {
  const fnToSlices = new Map();
  for (const s of slices) {
    for (const fn of s.wrapper_fns || []) {
      if (!fn || fn.length < 5) continue;
      if (!fnToSlices.has(fn)) fnToSlices.set(fn, []);
      fnToSlices.get(fn).push(s);
    }
  }

  const globalDomainConstants = [];
  const constRe = /\bconst\s+([A-Z0-9_]{4,48}(?:NODE_TYPE|TRIGGER|STATUS|STATE|ROLE|PERMISSION)[A-Z0-9_]*)\s*=\s*["']([^"']{3,80})["']/g;
  const waitFnRe = /\b(?:willNodeWait|isWaitingExecution)\b[\s\S]{0,420}/g;

  for (const { name, code } of jsSources) {
    let cm;
    while ((cm = constRe.exec(code)) !== null) {
      if (/(WAIT|MANUAL|SCHEDULE|WEBHOOK|FORM|ADMIN|OWNER|MEMBER|EXECUTION|WORKFLOW)/.test(cm[1])) {
        globalDomainConstants.push(`${cm[1]} = "${cm[2]}"`);
        if (globalDomainConstants.length >= 30) break;
      }
    }
    let wm;
    while ((wm = waitFnRe.exec(code)) !== null) {
      globalDomainConstants.push(wm[0].replace(/\s+/g, " ").trim().slice(0, 260));
      if (globalDomainConstants.length >= 36) break;
    }

    for (const [fnName, linkedSlices] of fnToSlices.entries()) {
      let pos = 0;
      let occurrences = 0;
      while (occurrences < 4) {
        const idx = code.indexOf(fnName, pos);
        if (idx < 0) break;
        pos = idx + fnName.length;
        occurrences += 1;
        const winStart = Math.max(0, idx - 650);
        const winEnd = Math.min(code.length, idx + 650);
        const snippet = code.slice(winStart, winEnd);
        if (snippet.includes("makeRestApiRequest")) continue;
        const cues = extractNeighborhoodCues(code, idx, 900);
        const permMatches = snippet.match(/[!A-Za-z0-9_$.]*(?:Permissions|can[A-Z]|isAdmin|isOwner|disabled|status|waiting|running|active)[A-Za-z0-9_$.]*/g) || [];
        for (const sl of linkedSlices) {
          for (const g of cues.guards) {
            if (!sl.guard_cues.includes(g) && sl.guard_cues.length < 10) sl.guard_cues.push(g);
          }
          for (const pm of permMatches.slice(0, 6)) {
            if (!sl.guard_cues.includes(pm) && sl.guard_cues.length < 10) sl.guard_cues.push(pm);
          }
          for (const st of cues.states) {
            if (!sl.state_cues.includes(st) && sl.state_cues.length < 12) sl.state_cues.push(st);
          }
          if (sl.code_slice.length < 1500 && (cues.guards.length > 0 || cues.states.length > 0 || permMatches.length > 0)) {
            sl.code_slice = `${sl.code_slice}\n--- caller (${name}) ---\n${prettifySnippet(snippet, 500)}`.slice(0, 1900);
          }
          sl.has_guard_or_state = sl.guard_cues.length > 0 || sl.state_cues.length > 0;
        }
      }
    }
  }

  const dedupConsts = [...new Set(globalDomainConstants)].slice(0, 25);
  if (dedupConsts.length > 0) {
    for (const sl of slices) {
      if (/workflow|execution/i.test(sl.path_template)) {
        for (const dc of dedupConsts.slice(0, 10)) {
          if (!sl.state_cues.includes(dc) && sl.state_cues.length < 14) {
            sl.state_cues.push(dc);
          }
        }
      }
    }
  }
}

function aggregateHits(allHits, globalPrefixes) {
  const byKey = new Map();
  for (const hit of allHits) {
    let finalPath = hit.path_template;
    if (
      globalPrefixes.length === 1 &&
      !finalPath.startsWith(globalPrefixes[0] + "/") &&
      !finalPath.startsWith("/api/") &&
      !finalPath.startsWith("/rest/") &&
      !finalPath.startsWith("/lib/") &&
      !finalPath.startsWith("/portal/") &&
      !finalPath.startsWith("/admin/")
    ) {
      finalPath = `${globalPrefixes[0]}${finalPath}`;
    }
    const key = `${hit.method} ${finalPath}`;
    if (!byKey.has(key)) {
      byKey.set(key, {
        slice_id: `S${String(byKey.size + 1).padStart(3, "0")}`,
        method: hit.method,
        path_template: finalPath,
        raw_path_template: hit.path_template,
        entity_guess: hit.entity_guess,
        is_mutating: hit.method !== "GET",
        body_keys: new Set(hit.body_keys || []),
        guard_cues: new Set(hit.guard_cues || []),
        state_cues: new Set(hit.state_cues || []),
        constants: new Set(hit.constants || []),
        wrapper_fns: new Set(hit.wrapper_fn ? [hit.wrapper_fn] : []),
        evidence_locations: [],
        code_slices: [],
      });
    }
    const agg = byKey.get(key);
    if (hit.wrapper_fn) agg.wrapper_fns.add(hit.wrapper_fn);
    for (const k of hit.body_keys || []) agg.body_keys.add(k);
    for (const g of hit.guard_cues || []) agg.guard_cues.add(g);
    for (const s of hit.state_cues || []) agg.state_cues.add(s);
    for (const c of hit.constants || []) agg.constants.add(c);
    if (agg.evidence_locations.length < 5) {
      agg.evidence_locations.push(`${hit.source}@${hit.offset}`);
    }
    if (hit.code_slice && agg.code_slices.length < 2 && !agg.code_slices.includes(hit.code_slice)) {
      agg.code_slices.push(hit.code_slice);
    }
  }

  const slices = [...byKey.values()].map((item) => ({
    slice_id: item.slice_id,
    method: item.method,
    path_template: item.path_template,
    raw_path_template: item.raw_path_template,
    entity_guess: item.entity_guess,
    is_mutating: item.is_mutating,
    has_guard_or_state: item.guard_cues.size > 0 || item.state_cues.size > 0,
    body_keys: [...item.body_keys].slice(0, 30),
    guard_cues: [...item.guard_cues].slice(0, 10),
    state_cues: [...item.state_cues].slice(0, 12),
    constants: [...item.constants].slice(0, 20),
    wrapper_fns: [...item.wrapper_fns].slice(0, 6),
    evidence: item.evidence_locations,
    code_slice: item.code_slices.join("\n---\n").slice(0, 1800),
  }));

  slices.sort((a, b) => {
    const scoreA = (a.is_mutating ? 4 : 0) + (a.guard_cues.length > 0 ? 3 : 0) + (a.state_cues.length > 0 ? 2 : 0);
    const scoreB = (b.is_mutating ? 4 : 0) + (b.guard_cues.length > 0 ? 3 : 0) + (b.state_cues.length > 0 ? 2 : 0);
    return scoreB - scoreA || a.slice_id.localeCompare(b.slice_id);
  });
  return slices;
}

async function main() {
  const args = process.argv.slice(2);
  let inputDir = null;
  let outPath = null;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--input-dir") inputDir = args[i + 1];
    else if (args[i] === "--out") outPath = args[i + 1];
  }
  if (!inputDir || !fs.existsSync(inputDir)) {
    process.stderr.write("usage: node ast_slice_js.mjs --input-dir <dir> [--out <slices.json>]\n");
    process.exit(2);
  }

  const parser = await loadBabelParser();
  const entries = fs.readdirSync(inputDir).sort();
  const allHits = [];
  const prefixSet = new Set();
  const fileStats = [];
  const jsSources = [];

  for (const name of entries) {
    const full = path.join(inputDir, name);
    const stat = fs.statSync(full);
    if (!stat.isFile()) continue;
    const raw = fs.readFileSync(full, "utf8");
    if (/\.(html?|php)$/i.test(name)) {
      const { formHits, inlineScripts, htmlPrefixes } = extractHtmlFormsAndScripts(raw, name);
      for (const hp of htmlPrefixes || []) prefixSet.add(hp);
      allHits.push(...formHits);
      for (let idx = 0; idx < inlineScripts.length; idx += 1) {
        const scriptCode = inlineScripts[idx];
        jsSources.push({ name: `${name}#script${idx}`, code: scriptCode });
        try {
          const res = parser ? analyzeJsWithAst(scriptCode, `${name}#script${idx}`, parser) : analyzeJsFallbackRegex(scriptCode, `${name}#script${idx}`);
          allHits.push(...res.hits);
          for (const p of res.basePrefixes) prefixSet.add(p);
        } catch {
          const res = analyzeJsFallbackRegex(scriptCode, `${name}#script${idx}`);
          allHits.push(...res.hits);
        }
      }
      fileStats.push({ file: name, bytes: stat.size, kind: "html" });
    } else if (/\.(m?js|jsx|tsx?)$/i.test(name)) {
      jsSources.push({ name, code: raw });
      try {
        const res = parser ? analyzeJsWithAst(raw, name, parser) : analyzeJsFallbackRegex(raw, name);
        allHits.push(...res.hits);
        for (const p of res.basePrefixes) prefixSet.add(p);
        fileStats.push({ file: name, bytes: stat.size, kind: parser ? "js_ast" : "js_regex", raw_hits: res.hits.length });
      } catch {
        const res = analyzeJsFallbackRegex(raw, name);
        allHits.push(...res.hits);
        for (const p of res.basePrefixes) prefixSet.add(p);
        fileStats.push({ file: name, bytes: stat.size, kind: "js_fallback", raw_hits: res.hits.length });
      }
    }
  }

  const globalPrefixes = [...prefixSet];
  const slices = aggregateHits(allHits, globalPrefixes);
  enrichCrossChunkContext(slices, jsSources);
  const result = {
    parser_mode: parser ? "babel_ast" : "regex_fallback",
    inferred_prefixes: globalPrefixes,
    stats: {
      files_scanned: fileStats.length,
      total_unique_endpoints: slices.length,
      mutating_endpoints: slices.filter((s) => s.is_mutating).length,
      guarded_or_stateful_endpoints: slices.filter((s) => s.has_guard_or_state).length,
    },
    files: fileStats,
    slices,
  };

  const serialized = JSON.stringify(result, null, 2);
  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(outPath, serialized, "utf8");
  } else {
    process.stdout.write(serialized + "\n");
  }
}

main().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err) + "\n");
  process.exit(1);
});
