#!/usr/bin/env node
/**
 * AST index for the API discovery demo.
 *
 * Babel is used only for parsing. Traversal, scope lookup and the deliberately
 * small expression resolver live here so the Python side receives plain JSON.
 * The resolver never guesses a value: anything it cannot prove is reported as
 * unresolved and kept as a named placeholder.
 */

import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
const REQUEST_PROPS = new Set(["get", "post", "put", "patch", "delete", "head", "options", "request"]);
const WRAPPER_NAME = /(request|api|fetch|http|client|axios|post|get|send|call|load|submit|create|update|delete|set|move|assign|archive|transfer|retry|stop|run)/i;

async function loadParser() {
  const candidates = [];
  try {
    candidates.push(await import("@babel/parser"));
  } catch {
    /* fall through */
  }
  const here = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = path.resolve(here, "..", "..");
  for (const base of [repoRoot, path.join(repoRoot, "web"), process.cwd()]) {
    try {
      const req = createRequire(path.join(base, "package.json"));
      const resolved = req.resolve("@babel/parser");
      candidates.push(await import(pathToFileURL(resolved).href));
      break;
    } catch {
      /* try the next location */
    }
  }
  for (const mod of candidates) {
    const parser = mod && mod.parse ? mod : mod && mod.default;
    if (parser && typeof parser.parse === "function") return parser;
  }
  return null;
}

function lineOf(node) {
  return node && node.loc ? node.loc.start.line : null;
}

function columnOf(node) {
  return node && node.loc ? node.loc.start.column + 1 : null;
}

function sourceOf(code, node, limit = 220) {
  if (!node || typeof node.start !== "number" || typeof node.end !== "number") return "";
  return code.slice(node.start, node.end).replace(/\s+/g, " ").trim().slice(0, limit);
}

function quoteOf(code, node) {
  if (!node || typeof node.start !== "number") return "";
  const start = Math.max(0, node.start - 70);
  const end = Math.min(code.length, (node.end || node.start) + 120);
  return code.slice(start, end).replace(/\s+/g, " ").trim().slice(0, 320);
}

function cleanName(value, fallback = "param") {
  const text = String(value || "").replace(/[^A-Za-z0-9_$]/g, "_").replace(/^_+|_+$/g, "");
  return text && !/^\d/.test(text) ? text : fallback;
}

function placeholderFor(node) {
  if (!node) return "param";
  if (node.type === "Identifier") return cleanName(node.name);
  if (node.type === "MemberExpression") {
    if (node.property && node.property.type === "Identifier") {
      const property = node.property.name;
      const object = node.object && node.object.type === "Identifier" ? node.object.name : "";
      if (["textContent", "innerText", "value", "id"].includes(property) &&
        /(Node|El|Element|Box|Field|Input)$/i.test(object)) {
        return cleanName(object.replace(/(Node|El|Element|Box|Field|Input)$/i, ""));
      }
      return cleanName(property);
    }
    if (node.property && node.property.type === "StringLiteral") return cleanName(node.property.value);
    if (node.property && node.property.type === "NumericLiteral") return "item";
  }
  if (node.type === "CallExpression") {
    if (node.callee && node.callee.type === "Identifier") return cleanName(node.callee.name, "value");
    if (node.callee && node.callee.property && node.callee.property.type === "Identifier") {
      return cleanName(node.callee.property.name, "value");
    }
  }
  return "param";
}

function unwrap(node) {
  let current = node;
  while (current && ["TSAsExpression", "TSTypeAssertion", "TSNonNullExpression",
    "ChainExpression", "ParenthesizedExpression", "SatisfiesExpression", "TypeCastExpression"]
    .includes(current.type)) {
    current = current.expression;
  }
  return current;
}

function objectEntries(node, code) {
  const value = unwrap(node);
  if (!value || value.type !== "ObjectExpression") return null;  const fields = [];
  for (const prop of value.properties || []) {
    if (prop.type !== "ObjectProperty" && prop.type !== "ObjectMethod") continue;
    let key = null;
    if (prop.key) {
      if (prop.key.type === "Identifier") key = prop.key.name;
      else if (prop.key.type === "StringLiteral" || prop.key.type === "NumericLiteral") key = String(prop.key.value);
    }
    if (!key) continue;
    if (prop.type === "ObjectMethod") {
      fields.push({ name: key, value_kind: "function", value_preview: "[method]", expr: key });
      continue;
    }
    let fieldValue = unwrap(prop.value);
    let kind = "expression";
    let preview = sourceOf(code, prop.value, 120);
    if (!fieldValue) kind = "unknown";
    else if (fieldValue.type === "StringLiteral" || fieldValue.type === "NumericLiteral" ||
      fieldValue.type === "BooleanLiteral" || fieldValue.type === "NullLiteral") {
      kind = "literal";
      preview = String(fieldValue.value);
    } else if (fieldValue.type === "Identifier") {
      kind = "identifier";
      preview = fieldValue.name;
    } else if (fieldValue.type === "MemberExpression") {
      kind = "member";
      preview = sourceOf(code, fieldValue, 120);
    } else if (fieldValue.type === "CallExpression") {
      kind = "call";
      preview = sourceOf(code, fieldValue, 120);
    } else if (fieldValue.type === "ObjectExpression" || fieldValue.type === "ArrayExpression") {
      kind = fieldValue.type === "ArrayExpression" ? "array" : "object";
      preview = sourceOf(code, fieldValue, 120);
    } else if (fieldValue.type === "TemplateLiteral") {
      kind = "template";
      preview = sourceOf(code, fieldValue, 120);
    }
    fields.push({ name: key, value_kind: kind, value_preview: preview, expr: sourceOf(code, prop.value, 160) });
  }
  return fields;
}

function objectFor(node, scope) {
  const value = unwrap(node);
  if (!value) return null;
  if (value.type === "ObjectExpression") return value;
  if (value.type === "Identifier") {
    const binding = lookup(value.name, scope);
    if (binding && binding.kind === "var" && binding.init) {
      const init = unwrap(binding.init);
      if (init && init.type === "ObjectExpression") return init;
    }
  }
  return null;
}

function makeScope(parent = null) {
  return { vars: new Map(), parent };
}

function declare(scope, name, binding) {
  if (name && !scope.vars.has(name)) scope.vars.set(name, binding);
}

function predeclareBody(scope, statements) {
  for (const stmt of statements || []) {
    if (!stmt) continue;
    if (stmt.type === "VariableDeclaration") {
      for (const decl of stmt.declarations || []) {
        if (decl.id && decl.id.type === "Identifier") {
          declare(scope, decl.id.name, { kind: "var", init: decl.init, node: decl, declaration: stmt.kind });
        }
      }
    } else if (stmt.type === "FunctionDeclaration" && stmt.id) {
      declare(scope, stmt.id.name, { kind: "function", node: stmt });
    } else if (stmt.type === "ClassDeclaration" && stmt.id) {
      declare(scope, stmt.id.name, { kind: "class", node: stmt });
    } else if (stmt.type === "ImportDeclaration") {
      for (const spec of stmt.specifiers || []) {
        if (spec.local && spec.local.type === "Identifier") {
          declare(scope, spec.local.name, { kind: "import", node: stmt });
        }
      }
    } else if (stmt.type === "ExportNamedDeclaration" && stmt.declaration) {
      predeclareBody(scope, [stmt.declaration]);
    } else if (stmt.type === "ExportDefaultDeclaration" && stmt.declaration) {
      const decl = stmt.declaration;
      if ((decl.type === "FunctionDeclaration" || decl.type === "ClassDeclaration") && decl.id) {
        declare(scope, decl.id.name, { kind: "function", node: decl });
      }
    }
  }
}

function functionScope(node, parent) {
  const scope = makeScope(parent);
  for (const param of node.params || []) {
    if (param.type === "Identifier") {
      declare(scope, param.name, { kind: "param", node: param });
    } else if (param.type === "AssignmentPattern" && param.left && param.left.type === "Identifier") {
      declare(scope, param.left.name, { kind: "param", node: param.left });
    } else if (param.type === "ObjectPattern") {
      for (const prop of param.properties || []) {
        if (prop.value && prop.value.type === "Identifier") {
          declare(scope, prop.value.name, { kind: "param", node: prop.value });
        }
      }
    }
  }
  if (node.body && node.body.type === "BlockStatement") {
    predeclareBody(scope, node.body.body);
  }
  return scope;
}

function lookup(name, scope) {
  let current = scope;
  while (current) {
    if (current.vars.has(name)) return current.vars.get(name);
    current = current.parent;
  }
  return null;
}

function resolve(node, scope, depth = 0, seen = new Set()) {
  const result = { value: null, expr: sourceOfSafe(node), sources: [], unresolved: [] };
  const value = unwrap(node);
  if (!value || depth > 5 || seen.has(value)) return result;
  seen.add(value);
  const finish = (text, source = null, unresolved = null) => {
    if (text !== null && text !== undefined) result.value = String(text);
    if (source) result.sources.push(source);
    if (unresolved) result.unresolved.push(unresolved);
    return result;
  };
  try {
    if (value.type === "StringLiteral") return finish(value.value);
    if (value.type === "NumericLiteral") return finish(String(value.value));
    if (value.type === "BooleanLiteral") return finish(String(value.value));
    if (value.type === "NullLiteral") return finish("null");
    if (value.type === "TemplateLiteral") {
      let text = "";
      for (let index = 0; index < value.quasis.length; index += 1) {
        text += value.quasis[index].value.cooked ?? value.quasis[index].value.raw ?? "";
        const expr = value.expressions[index];
        if (expr) {
          const resolved = resolve(expr, scope, depth + 1, seen);
          if (resolved.value !== null) {
            text += resolved.value;
            result.sources.push(...resolved.sources);
          } else {
            const name = placeholderFor(expr);
            text += `{${name}}`;
            result.unresolved.push(`template expression unresolved: ${sourceOfSafe(expr)} -> {${name}}`);
            result.sources.push({ name, role: "path", expr: sourceOfSafe(expr), line: lineOf(expr) });
          }
        }
      }
      return finish(text);
    }
    if (value.type === "BinaryExpression") {
      if (value.operator !== "+") return result;
      const left = resolve(value.left, scope, depth + 1, seen);
      const right = resolve(value.right, scope, depth + 1, seen);
      result.sources.push(...left.sources, ...right.sources);
      result.unresolved.push(...left.unresolved, ...right.unresolved);
      if (left.value !== null && right.value !== null) return finish(left.value + right.value);
      const leftText = left.value !== null ? left.value : `{${placeholderFor(value.left)}}`;
      const rightText = right.value !== null ? right.value : `{${placeholderFor(value.right)}}`;
      return finish(leftText + rightText);
    }
    if (value.type === "Identifier") {
      const binding = lookup(value.name, scope);
      if (!binding) {
        result.unresolved.push(`identifier unresolved: ${value.name}`);
        return finish(`{${cleanName(value.name)}}`);
      }
      if (binding.kind === "param") {
        return finish(`{${cleanName(value.name)}}`, {
          name: cleanName(value.name), role: "path", expr: value.name, line: lineOf(value),
        });
      }
      if (binding.kind === "var" && binding.init) {
        const inner = resolve(binding.init, scope, depth + 1, seen);
        result.sources.push({ name: value.name, role: "source", expr: sourceOfSafe(binding.init), line: lineOf(binding.init) });
        result.unresolved.push(...inner.unresolved);
        return finish(inner.value);
      }
      result.unresolved.push(`imported/function identifier: ${value.name}`);
      return finish(`{${cleanName(value.name)}}`);
    }
    if (value.type === "MemberExpression") {
      const object = unwrap(value.object);
      let property = null;
      if (!value.computed && value.property && value.property.type === "Identifier") property = value.property.name;
      if (value.computed && value.property && value.property.type === "StringLiteral") property = value.property.value;
      if (object && object.type === "Identifier" && property) {
        const binding = lookup(object.name, scope);
        if (binding && binding.kind === "var" && binding.init) {
          const entries = objectEntries(binding.init, "");
          if (entries) {
            const field = entries.find((item) => item.name === property);
            if (field && (field.value_kind === "literal" || field.value_kind === "template")) {
              return finish(field.value_preview);
            }
          }
          const resolvedObject = resolve(binding.init, scope, depth + 1, seen);
          if (resolvedObject.value !== null) {
            const base = resolvedObject.value.replace(/\/+$/, "");
            return finish(`${base}/{${cleanName(property)}}`, {
              name: cleanName(property), role: "path", expr: sourceOfSafe(value), line: lineOf(value),
            });
          }
        }
      }
      const name = placeholderFor(value);
      result.unresolved.push(`member expression unresolved: ${sourceOfSafe(value)}`);
      return finish(`{${cleanName(name)}}`, {
        name: cleanName(name), role: "path", expr: sourceOfSafe(value), line: lineOf(value),
      });
    }
    if (value.type === "CallExpression") {
      const callee = unwrap(value.callee);
      if (callee && callee.type === "Identifier" && ["String", "encodeURIComponent", "decodeURIComponent"].includes(callee.name)) {
        return resolve(value.arguments && value.arguments[0], scope, depth + 1, seen);
      }
      if (callee && callee.type === "MemberExpression" && callee.property &&
        callee.property.type === "Identifier" && ["toString", "trim"].includes(callee.property.name)) {
        return resolve(callee.object, scope, depth + 1, seen);
      }
      if (callee && callee.type === "Identifier" && callee.name === "JSON.stringify") {
        return resolve(value.arguments && value.arguments[0], scope, depth + 1, seen);
      }
      result.unresolved.push(`call expression unresolved: ${sourceOfSafe(value)}`);
      return result;
    }
    if (value.type === "ConditionalExpression") {
      const consequent = resolve(value.consequent, scope, depth + 1, seen);
      const alternate = resolve(value.alternate, scope, depth + 1, seen);
      if (consequent.value !== null && consequent.value === alternate.value) return finish(consequent.value);
      result.unresolved.push(`conditional URL unresolved: ${sourceOfSafe(value)}`);
      const name = placeholderFor(value.test);
      return finish(`{${name}}`, { name, role: "path", expr: sourceOfSafe(value), line: lineOf(value) });
    }
    if (value.type === "LogicalExpression") {
      const right = resolve(value.right, scope, depth + 1, seen);
      if (right.value !== null) return finish(right.value);
      return resolve(value.left, scope, depth + 1, seen);
    }
    if (value.type === "SequenceExpression") {
      const last = value.expressions && value.expressions[value.expressions.length - 1];
      return resolve(last, scope, depth + 1, seen);
    }
  } catch {
    result.unresolved.push(`resolver error near: ${sourceOfSafe(node)}`);
  }
  return result;
}

function sourceOfSafe(node) {
  if (!node) return "";
  if (node.type === "Identifier") return node.name;
  if (node.type === "StringLiteral") return JSON.stringify(node.value);
  if (node.type === "MemberExpression") {
    const object = sourceOfSafe(node.object);
    const property = node.computed ? sourceOfSafe(node.property) : sourceOfSafe(node.property);
    return `${object}.${property}`;
  }
  if (node.type === "TemplateLiteral") {
    let text = "";
    for (let index = 0; index < node.quasis.length; index += 1) {
      text += node.quasis[index].value.cooked ?? node.quasis[index].value.raw ?? "";
      if (node.expressions[index]) text += "${" + sourceOfSafe(node.expressions[index]) + "}";
    }
    return text;
  }
  if (node.type === "CallExpression") return `${sourceOfSafe(node.callee)}(...)`;
  if (node.type === "ObjectExpression") return "{...}";
  return node.type || "";
}

function methodFromValue(text) {
  if (!text) return null;
  const upper = String(text).trim().toUpperCase();
  return HTTP_METHODS.has(upper) ? upper : null;
}

function normalizePath(value) {
  if (value === null || value === undefined) return null;
  let text = String(value).trim();
  if (!text || text.startsWith("data:") || text.startsWith("blob:") || text.startsWith("javascript:")) return null;
  let full = text;
  let queryFields = [];
  if (text.startsWith("http://") || text.startsWith("https://")) {
    try {
      const url = new URL(text);
      queryFields = [...url.searchParams.keys()];
      full = url.pathname;
      if (!full.startsWith("/")) full = "/" + full;
    } catch {
      return null;
    }
  } else if (text.startsWith("//")) {
    try {
      const url = new URL(`http:${text}`);
      queryFields = [...url.searchParams.keys()];
      full = url.pathname;
    } catch {
      return null;
    }
  } else {
    const q = text.indexOf("?");
    if (q >= 0) {
      queryFields = text.slice(q + 1).split("&").filter(Boolean).map((pair) => pair.split("=")[0]).filter(Boolean);
      text = text.slice(0, q);
    }
    full = text;
  }
  if (!full.startsWith("/")) full = "/" + full;
  full = full.replace(/\/{2,}/g, "/");
  full = full.replace(/:([A-Za-z_][A-Za-z0-9_]*)/g, "{$1}");
  if (full.length > 300) return null;
  return { path: full, query_fields: [...new Set(queryFields)] };
}

function hasPlaceholder(text) {
  return typeof text === "string" && /\{[A-Za-z_][A-Za-z0-9_]*\}/.test(text);
}

function joinBase(base, requestPath) {
  if (!base || !requestPath) return requestPath;
  if (requestPath.startsWith("http://") || requestPath.startsWith("https://")) return requestPath;
  const cleanBase = String(base).replace(/\/+$/, "");
  if (!cleanBase) return requestPath;
  if (requestPath === cleanBase || requestPath.startsWith(cleanBase + "/")) return requestPath;
  return `${cleanBase}/${String(requestPath).replace(/^\/+/, "")}`;
}

function substitute(template, mapping) {
  if (typeof template !== "string") return template;
  let unresolved = [];
  const text = template.replace(/\{([A-Za-z_$][A-Za-z0-9_$]*)\}/g, (match, name) => {
    if (Object.prototype.hasOwnProperty.call(mapping, name)) {
      const mapped = mapping[name];
      if (mapped && mapped.value !== null && mapped.value !== undefined) return mapped.value;
    }
    unresolved.push(`wrapper parameter not bound: ${name}`);
    return match;
  });
  return { text, unresolved };
}

function negateExprSource(code, node) {
  const inner = unwrap(node);
  if (!inner) return "";
  if (inner.type === "UnaryExpression" && inner.operator === "!") {
    return sourceOf(code, inner.argument, 220);
  }
  const text = sourceOf(code, inner, 220);
  if (!text) return "";
  if (inner.type === "Identifier" || inner.type === "MemberExpression" || inner.type === "CallExpression") {
    return `!${text}`;
  }
  return `!(${text})`;
}

function buildConditionStack(ancestors, code = "") {
  const conditions = [];
  for (let index = ancestors.length - 1; index >= 0 && conditions.length < 6; index -= 1) {
    const item = ancestors[index];
    const node = item.node;
    if (!node) continue;
    if (node.type === "IfStatement" && node.test) {
      if (item.key === "consequent") {
        conditions.push({
          kind: "if",
          expr: code ? sourceOf(code, node.test, 220) : sourceOfSafe(node.test),
          negated: false,
          line: lineOf(node.test),
        });
      } else if (item.key === "alternate") {
        conditions.push({
          kind: "else",
          expr: code ? negateExprSource(code, node.test) : `!(${sourceOfSafe(node.test)})`,
          raw_test: code ? sourceOf(code, node.test, 220) : sourceOfSafe(node.test),
          negated: true,
          line: lineOf(node.test),
        });
      }
    } else if (node.type === "ConditionalExpression" && (item.key === "consequent" || item.key === "alternate")) {
      const negated = item.key === "alternate";
      conditions.push({
        kind: "ternary",
        expr: negated
          ? (code ? negateExprSource(code, node.test) : `!(${sourceOfSafe(node.test)})`)
          : (code ? sourceOf(code, node.test, 220) : sourceOfSafe(node.test)),
        raw_test: code ? sourceOf(code, node.test, 220) : sourceOfSafe(node.test),
        negated,
        line: lineOf(node.test),
      });
    } else if (node.type === "LogicalExpression" && item.key === "right") {
      const negated = node.operator === "||";
      conditions.push({
        kind: "logical_guard",
        expr: negated
          ? (code ? negateExprSource(code, node.left) : `!(${sourceOfSafe(node.left)})`)
          : (code ? sourceOf(code, node.left, 220) : sourceOfSafe(node.left)),
        raw_test: code ? sourceOf(code, node.left, 220) : sourceOfSafe(node.left),
        negated,
        line: lineOf(node),
      });
    } else if (node.type === "SwitchCase") {
      conditions.push({ kind: "switch_case", expr: sourceOfSafe(node.test), negated: false, line: lineOf(node) });
    }
  }
  return conditions;
}

function collectParams(pathInfo, urlResolved, bodyFields) {
  const params = [];
  if (urlResolved && urlResolved.sources) params.push(...urlResolved.sources);
  for (const field of pathInfo ? pathInfo.query_fields : []) {
    params.push({ name: field, role: "query", expr: `?${field}`, line: null });
  }
  for (const field of bodyFields || []) {
    params.push({ name: field.name, role: "body", source: field.value_kind, expr: field.expr, line: null });
  }
  const unique = [];
  const seen = new Set();
  for (const param of params) {
    const key = `${param.role}|${param.name}|${param.expr}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(param);
  }
  return unique;
}

function blockAlwaysExits(node) {
  if (!node) return false;
  if (node.type === "ReturnStatement" || node.type === "ThrowStatement") return true;
  if (node.type === "BlockStatement" && Array.isArray(node.body) && node.body.length > 0) {
    const last = node.body[node.body.length - 1];
    return last && (last.type === "ReturnStatement" || last.type === "ThrowStatement");
  }
  return false;
}

function unwrapEventHandler(node, code) {
  const val = unwrap(node);
  if (!val) return null;
  if (val.type === "Identifier") return { handler: val.name, kind: "identifier", emit_event: null };
  if (val.type === "MemberExpression") return { handler: sourceOf(code, val, 120), kind: "member", emit_event: null };
  if (val.type === "CallExpression") {
    const callee = unwrap(val.callee);
    const calleeName = callee && callee.type === "Identifier" ? callee.name :
      (callee && callee.property && (callee.property.name || callee.property.value)) || "";
    // e.g. withModifiers(onStopExecution, ["stop"])
    if (val.arguments && val.arguments.length > 0 && /withModifiers|debounce|throttle|bind/i.test(calleeName)) {
      return unwrapEventHandler(val.arguments[0], code);
    }
    return { handler: sourceOf(code, val, 140), kind: "call", emit_event: null };
  }
  if (val.type === "ArrowFunctionExpression" || val.type === "FunctionExpression") {
    let body = val.body;
    if (body && body.type === "BlockStatement" && body.body.length === 1) {
      const only = body.body[0];
      if (only.type === "ExpressionStatement") body = only.expression;
      else if (only.type === "ReturnStatement") body = only.argument;
    }
    body = unwrap(body);
    if (body && body.type === "CallExpression") {
      const callee = unwrap(body.callee);
      const cname = callee && callee.type === "Identifier" ? callee.name :
        (callee && callee.property && (callee.property.name || callee.property.value)) || null;
      if (cname && /^(\$?emit\d*)$/.test(cname) && body.arguments && body.arguments[0] &&
          body.arguments[0].type === "StringLiteral") {
        return { handler: cname, kind: "emit", emit_event: body.arguments[0].value };
      }
      if (cname) return { handler: cname, kind: "arrow_call", emit_event: null };
    }
    return { handler: sourceOf(code, val, 160), kind: "inline_fn", emit_event: null };
  }
  if (val.type === "LogicalExpression" && val.operator === "||" && val.right) {
    // Vue template cache pattern: _cache[1] || (_cache[1] = ($event) => ...)
    const right = unwrap(val.right);
    if (right && right.type === "AssignmentExpression") {
      return unwrapEventHandler(right.right, code);
    }
    return unwrapEventHandler(right, code);
  }
  return null;
}

function extractPredicateInfo(fnNode, name, kind, code) {
  if (!fnNode || !name) return null;
  const body = fnNode.body;
  if (!body) return null;
  const params = (fnNode.params || []).map((p) => sourceOf(code, p, 80));
  const truePaths = [];
  const valueMappings = [];
  let singleExpr = null;

  if (body.type !== "BlockStatement") {
    singleExpr = sourceOf(code, body, 320);
    return {
      name,
      kind,
      params,
      expr: singleExpr,
      true_paths: [],
      value_mappings: [],
      line: lineOf(fnNode),
    };
  }

  // Single return statement in block: { return expr; }
  if (body.body.length === 1 && body.body[0].type === "ReturnStatement" && body.body[0].argument) {
    singleExpr = sourceOf(code, body.body[0].argument, 320);
    return {
      name,
      kind,
      params,
      expr: singleExpr,
      true_paths: [],
      value_mappings: [],
      line: lineOf(fnNode),
    };
  }

  function scanStatements(stmts, activeConds, depth) {
    if (!Array.isArray(stmts) || depth > 5) return;
    const localConds = [...activeConds];
    for (const stmt of stmts) {
      if (!stmt) continue;
      if (stmt.type === "ReturnStatement") {
        const arg = unwrap(stmt.argument);
        if (arg && arg.type === "BooleanLiteral" && arg.value === true && localConds.length > 0) {
          truePaths.push(localConds.slice(0, 6));
        } else if (arg && arg.type !== "BooleanLiteral" && arg.type !== "NullLiteral" &&
                   !(arg.type === "UnaryExpression" && arg.operator === "void")) {
          const retText = sourceOf(code, arg, 260);
          if (localConds.length > 0 && /===|!==|includes\(|&&|\|\||!/.test(retText)) {
            truePaths.push([...localConds, { expr: retText, negated: false, line: lineOf(stmt) }]);
          } else if (localConds.length === 0 && !singleExpr) {
            singleExpr = retText;
          }
        }
      } else if (stmt.type === "ExpressionStatement" && stmt.expression &&
                 stmt.expression.type === "AssignmentExpression" &&
                 stmt.expression.operator === "=") {
        const left = unwrap(stmt.expression.left);
        const right = unwrap(stmt.expression.right);
        if (left && left.type === "MemberExpression" && left.property &&
            left.property.type === "Identifier" &&
            right && right.type === "StringLiteral" && localConds.length > 0) {
          valueMappings.push({
            target: sourceOf(code, left, 80),
            target_prop: left.property.name,
            mapped_value: right.value,
            conditions: localConds.slice(0, 6),
            line: lineOf(stmt),
          });
        }
      } else if (stmt.type === "IfStatement" && stmt.test) {
        const testExpr = sourceOf(code, stmt.test, 220);
        const posCond = { expr: testExpr, negated: false, line: lineOf(stmt.test) };
        const negCond = { expr: negateExprSource(code, stmt.test), raw_test: testExpr, negated: true, line: lineOf(stmt.test) };
        const consStmts = stmt.consequent
          ? (stmt.consequent.type === "BlockStatement" ? stmt.consequent.body : [stmt.consequent])
          : [];
        scanStatements(consStmts, [...localConds, posCond], depth + 1);
        if (stmt.alternate) {
          const altStmts = stmt.alternate.type === "BlockStatement"
            ? stmt.alternate.body
            : [stmt.alternate];
          scanStatements(altStmts, [...localConds, negCond], depth + 1);
        } else if (blockAlwaysExits(stmt.consequent)) {
          localConds.push(negCond);
        }
      }
    }
  }

  scanStatements(body.body, [], 0);
  if (truePaths.length > 0 || valueMappings.length > 0 || (kind === "computed" && singleExpr)) {
    const finalKind = valueMappings.length > 0 && truePaths.length === 0 ? "status_mapper" : kind;
    return {
      name,
      kind: finalKind,
      params,
      expr: singleExpr,
      true_paths: truePaths.slice(0, 12),
      value_mappings: valueMappings.slice(0, 24),
      line: lineOf(fnNode),
    };
  }
  return null;
}

function collectSemantic(program, code, options = {}) {
  const targetLines = new Set(options.target_lines || []);
  const targetSymbols = options.target_symbols || [];
  const targetHits = new Set();
  function isTarget(node, text = "", inheritedTarget = false) {
    if (inheritedTarget) {
      targetHits.add("target_function");
      return true;
    }
    const line = lineOf(node);
    if (line !== null && targetLines.has(line)) {
      targetHits.add(String(line));
      return true;
    }
    if (line !== null && node.loc && node.loc.end && typeof node.end === "number" &&
        [...targetLines].some((targetLine) => targetLine >= line && targetLine <= (node.loc.end.line || line))) {
      targetHits.add(`range:${line}-${node.loc.end.line}`);
      return true;
    }
    if (targetSymbols.some((symbol) => symbol && text.includes(symbol))) {
      targetHits.add(`symbol:${text.slice(0, 80)}`);
      return true;
    }
    return false;
  }
  const functions = [];
  const calls = [];
  const assignments = [];
  const declarations = [];
  const returns = [];
  const earlyGuards = [];
  const uiHandlers = [];
  const emits = [];
  const predicates = [];
  const moduleImports = [];
  const limits = {
    functions: 60000,
    calls: 160000,
    assignments: 60000,
    declarations: 90000,
    returns: 50000,
    early_guards: 30000,
    ui_handlers: 20000,
    emits: 15000,
    predicates: 25000,
  };
  const counts = {
    functions: 0,
    calls: 0,
    assignments: 0,
    declarations: 0,
    returns: 0,
    early_guards: 0,
    ui_handlers: 0,
    emits: 0,
    predicates: 0,
  };
  const truncated = {
    functions: false,
    calls: false,
    assignments: false,
    declarations: false,
    returns: false,
    early_guards: false,
    ui_handlers: false,
    emits: false,
    predicates: false,
  };
  let maxLine = 0;
  let scopeSeq = 0;

  function makeLexScope(parent = null) {
    scopeSeq += 1;
    return { id: `s${scopeSeq}`, parent, bindings: new Map() };
  }

  function bindLex(lexScope, name, node) {
    if (!lexScope || !name) return null;
    if (!lexScope.bindings.has(name)) {
      lexScope.bindings.set(name, `${lexScope.id}:${name}@${lineOf(node) || 0}`);
    }
    return lexScope.bindings.get(name);
  }

  function lookupLexDecl(lexScope, name) {
    if (!name) return null;
    let cur = lexScope;
    while (cur) {
      if (cur.bindings.has(name)) return cur.bindings.get(name);
      cur = cur.parent;
    }
    return null;
  }

  function bindPattern(lexScope, pat) {
    if (!pat) return;
    if (pat.type === "Identifier") {
      bindLex(lexScope, pat.name, pat);
    } else if (pat.type === "AssignmentPattern") {
      bindPattern(lexScope, pat.left);
    } else if (pat.type === "RestElement") {
      bindPattern(lexScope, pat.argument);
    } else if (pat.type === "ObjectPattern") {
      for (const prop of pat.properties || []) {
        if (prop.type === "RestElement") bindPattern(lexScope, prop.argument);
        else if (prop.value) bindPattern(lexScope, prop.value);
      }
    } else if (pat.type === "ArrayPattern") {
      for (const el of pat.elements || []) bindPattern(lexScope, el);
    }
  }

  function predeclareLex(lexScope, stmts) {
    if (!Array.isArray(stmts)) return;
    for (const stmt of stmts) {
      if (!stmt) continue;
      if (stmt.type === "VariableDeclaration") {
        for (const decl of stmt.declarations || []) {
          bindPattern(lexScope, decl.id);
        }
      } else if ((stmt.type === "FunctionDeclaration" || stmt.type === "ClassDeclaration") && stmt.id) {
        bindLex(lexScope, stmt.id.name, stmt);
      } else if (stmt.type === "ImportDeclaration") {
        const src = stmt.source ? stmt.source.value : "";
        for (const spec of stmt.specifiers || []) {
          if (spec.local && spec.local.type === "Identifier") {
            const did = bindLex(lexScope, spec.local.name, spec);
            const imported = spec.type === "ImportDefaultSpecifier"
              ? "default"
              : (spec.type === "ImportNamespaceSpecifier"
                ? "*"
                : (spec.imported ? (spec.imported.name || spec.imported.value) : spec.local.name));
            moduleImports.push({
              local: spec.local.name,
              imported,
              source: src,
              decl_id: did,
              line: lineOf(stmt),
            });
          }
        }
      } else if (stmt.type === "ExportNamedDeclaration" && stmt.declaration) {
        predeclareLex(lexScope, [stmt.declaration]);
      } else if (stmt.type === "ExportDefaultDeclaration" && stmt.declaration) {
        const d = stmt.declaration;
        if ((d.type === "FunctionDeclaration" || d.type === "ClassDeclaration") && d.id) {
          bindLex(lexScope, d.id.name, d);
        }
      }
    }
  }

  function baseIdentName(node) {
    let cur = unwrap(node);
    while (cur && cur.type === "MemberExpression") {
      cur = unwrap(cur.object);
    }
    return cur && cur.type === "Identifier" ? cur.name : null;
  }

  function functionName(node, parent, key) {
    if (node.id && node.id.name) return node.id.name;
    if (parent && parent.type === "VariableDeclarator" && key === "init" &&
      parent.id && parent.id.type === "Identifier") {
      return parent.id.name;
    }
    if ((node.type === "ObjectMethod" || node.type === "ClassMethod") && node.key) {
      return node.key.name || node.key.value || null;
    }
    return null;
  }

  const rootLexScope = makeLexScope(null);
  if (program && program.body) predeclareLex(rootLexScope, program.body);

  function walk(node, currentFunction = null, parent = null, parentKey = null,
                inheritedTarget = false, ancestors = [], lexScope = rootLexScope) {
    if (!node || typeof node.type !== "string") return;
    const isFunction = ["FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression",
      "ObjectMethod", "ClassMethod"].includes(node.type);
    const startLine = lineOf(node);
    const endLine = node.loc && node.loc.end ? node.loc.end.line : startLine;
    const functionTarget = isFunction && startLine !== null &&
      [...targetLines].some((targetLine) => targetLine >= startLine && targetLine <= endLine);
    const nextTarget = inheritedTarget || functionTarget;
    const nextFunction = isFunction
      ? (functionName(node, parent, parentKey) || currentFunction)
      : currentFunction;

    let innerScope = lexScope;
    if (isFunction) {
      innerScope = makeLexScope(lexScope);
      for (const param of node.params || []) bindPattern(innerScope, param);
      if (node.body && node.body.type === "BlockStatement") {
        predeclareLex(innerScope, node.body.body);
      }
    } else if (node.type === "BlockStatement" && !(parent && ["FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression", "ObjectMethod", "ClassMethod"].includes(parent.type) && parentKey === "body")) {
      innerScope = makeLexScope(lexScope);
      predeclareLex(innerScope, node.body);
    } else if (node.type === "CatchClause") {
      innerScope = makeLexScope(lexScope);
      if (node.param) bindPattern(innerScope, node.param);
    }

    if (isFunction) {
      counts.functions += 1;
      maxLine = Math.max(maxLine, lineOf(node) || 0);
      const ownName = functionName(node, parent, parentKey);
      const fnDeclId = ownName ? lookupLexDecl(lexScope, ownName) : null;
      if (functions.length < limits.functions || isTarget(node, sourceOf(code, node, 240), nextTarget)) {
        functions.push({
          name: nextFunction,
          type: node.type,
          params: (node.params || []).map((param) => sourceOf(code, param, 120)),
          line: startLine,
          end_line: endLine,
          start: node.start ?? null,
          end: node.end ?? null,
          async: Boolean(node.async),
          scope_id: innerScope.id,
          decl_id: fnDeclId,
        });
      } else {
        truncated.functions = true;
      }
      // Check if named function is a boolean predicate or status mapper
      if (ownName && predicates.length < limits.predicates) {
        const pred = extractPredicateInfo(node, ownName, "boolean_fn", code);
        if (pred && (pred.true_paths.length > 0 || pred.value_mappings.length > 0)) {
          counts.predicates += 1;
          predicates.push({
            ...pred,
            function_name: currentFunction,
            scope_id: lexScope.id,
            decl_id: fnDeclId,
          });
        }
      }
    }

    if (node.type === "BlockStatement" && Array.isArray(node.body)) {
      const blockEnd = endLine;
      for (const stmt of node.body) {
        if (stmt && stmt.type === "IfStatement" && stmt.test && !stmt.alternate && blockAlwaysExits(stmt.consequent)) {
          counts.early_guards += 1;
          if (earlyGuards.length < limits.early_guards || nextTarget) {
            const stmtStart = lineOf(stmt);
            const stmtEnd = stmt.loc && stmt.loc.end ? stmt.loc.end.line : stmtStart;
            earlyGuards.push({
              function_name: nextFunction,
              line: stmtStart,
              stmt_end_line: stmtEnd,
              block_end_line: blockEnd,
              scope_id: innerScope.id,
              raw_test: sourceOf(code, stmt.test, 220),
              effective_expr: negateExprSource(code, stmt.test),
            });
          } else {
            truncated.early_guards = true;
          }
        }
      }
    }

    if (node.type === "ObjectExpression" && Array.isArray(node.properties) && node.properties.length > 0) {
      const eventProps = [];
      let disabledExpr = null;
      let testId = null;
      for (const prop of node.properties) {
        if (!prop || prop.type !== "ObjectProperty" || !prop.key) continue;
        const key = prop.key.type === "Identifier" ? prop.key.name
          : (prop.key.type === "StringLiteral" ? prop.key.value : null);
        if (!key) continue;
        if (/^on[A-Z]/.test(key)) {
          const parsed = unwrapEventHandler(prop.value, code);
          if (parsed && parsed.handler) {
            eventProps.push({ event: key, ...parsed, line: lineOf(prop) });
          }
        } else if (key === "disabled") {
          disabledExpr = sourceOf(code, prop.value, 180);
        } else if (key === "data-test-id" || key === "data-testid") {
          testId = prop.value && prop.value.type === "StringLiteral"
            ? prop.value.value : sourceOf(code, prop.value, 80);
        }
      }
      if (eventProps.length > 0) {
        const guards = buildConditionStack(ancestors, code);
        let componentName = null;
        const parentEntry = ancestors.length > 0 ? ancestors[ancestors.length - 1] : null;
        if (parentEntry && parentEntry.node && parentEntry.node.type === "CallExpression") {
          const vargs = parentEntry.node.arguments || [];
          if (vargs.length >= 2 && vargs[0]) {
            const firstArg = unwrap(vargs[0]);
            if (firstArg && firstArg.type === "Identifier") {
              componentName = firstArg.name;
            } else if (firstArg && firstArg.type === "StringLiteral") {
              componentName = firstArg.value;
            } else if (firstArg && firstArg.type === "MemberExpression") {
              componentName = sourceOf(code, firstArg, 80);
            }
          }
        }
        for (const ep of eventProps) {
          counts.ui_handlers += 1;
          if (uiHandlers.length < limits.ui_handlers || nextTarget) {
            uiHandlers.push({
              event: ep.event,
              handler: ep.handler,
              handler_kind: ep.kind,
              emit_event: ep.emit_event,
              component: componentName,
              disabled: disabledExpr,
              test_id: testId,
              guards,
              function_name: nextFunction,
              scope_id: innerScope.id,
              line: ep.line || startLine,
            });
          } else {
            truncated.ui_handlers = true;
          }
        }
      }
    }

    if (node.type === "CallExpression") {
      counts.calls += 1;
      const callee = unwrap(node.callee);
      const calleeName = callee && callee.type === "Identifier" ? callee.name :
        (callee && callee.property && (callee.property.name || callee.property.value)) || null;
      const calleeDeclId = callee && callee.type === "Identifier"
        ? lookupLexDecl(innerScope, callee.name)
        : null;
      const enclosingGuards = ancestors.length > 0 ? buildConditionStack(ancestors, code) : [];
      if (calls.length < limits.calls || isTarget(node, sourceOf(code, node, 240), nextTarget)) {
        const callRecord = {
          callee: sourceOf(code, node.callee, 180),
          callee_name: calleeName,
          callee_decl_id: calleeDeclId,
          args: (node.arguments || []).map((arg) => sourceOf(code, arg, 220)),
          arg_decl_ids: (node.arguments || []).map((arg) => {
            const base = baseIdentName(arg);
            return base ? lookupLexDecl(innerScope, base) : null;
          }),
          function_name: nextFunction,
          scope_id: innerScope.id,
          line: lineOf(node),
        };
        if (enclosingGuards.length > 0) {
          callRecord.guards = enclosingGuards;
        }
        calls.push(callRecord);
      } else {
        truncated.calls = true;
      }
      if (calleeName && /^\$?emit\d*$/.test(calleeName) && node.arguments && node.arguments[0] &&
          node.arguments[0].type === "StringLiteral") {
        counts.emits += 1;
        if (emits.length < limits.emits || nextTarget) {
          emits.push({
            event_name: node.arguments[0].value,
            function_name: nextFunction,
            scope_id: innerScope.id,
            line: lineOf(node),
            args: (node.arguments || []).slice(1).map((arg) => sourceOf(code, arg, 160)),
          });
        } else {
          truncated.emits = true;
        }
      }
    }

    if (node.type === "AssignmentExpression") {
      counts.assignments += 1;
      const leftNode = unwrap(node.left);
      const targetBase = baseIdentName(leftNode);
      const targetDeclId = targetBase ? lookupLexDecl(innerScope, targetBase) : null;
      const targetIsBare = Boolean(leftNode && leftNode.type === "Identifier");
      const assignGuards = ancestors.length > 0 ? buildConditionStack(ancestors, code) : [];
      if (assignments.length < limits.assignments || isTarget(node, sourceOf(code, node, 240), nextTarget)) {
        const assignRec = {
          target: sourceOf(code, node.left, 220),
          source: sourceOf(code, node.right, 260),
          operator: node.operator,
          function_name: nextFunction,
          scope_id: innerScope.id,
          target_decl_id: targetDeclId,
          target_is_bare: targetIsBare,
          line: lineOf(node),
        };
        if (assignGuards.length > 0) {
          assignRec.guards = assignGuards;
        }
        assignments.push(assignRec);
      } else {
        truncated.assignments = true;
      }
    }

    if (node.type === "VariableDeclarator") {
      counts.declarations += 1;
      const init = unwrap(node.init);
      const varName = node.id && node.id.type === "Identifier" ? node.id.name :
        (node.id && sourceOf(code, node.id, 120)) || null;
      const varDeclId = varName ? lookupLexDecl(innerScope, varName) : null;
      const initCall = init && init.type === "CallExpression"
        ? (init.callee && (init.callee.name || init.callee.property?.name)) : null;
      if (declarations.length < limits.declarations || isTarget(node, sourceOf(code, node, 240), nextTarget)) {
        declarations.push({
          name: varName,
          decl_id: varDeclId,
          scope_id: innerScope.id,
          init: sourceOf(code, node.init, 220),
          init_call: initCall,
          function_name: nextFunction,
          line: lineOf(node),
        });
      } else {
        truncated.declarations = true;
      }
      // Extract computed(() => ...) or computed({ get: () => ... }) predicates/getters
      if (varName && init && init.type === "CallExpression" &&
          (initCall === "computed" || initCall === "useMemo") &&
          init.arguments && init.arguments[0]) {
        let getterFn = unwrap(init.arguments[0]);
        if (getterFn && getterFn.type === "ObjectExpression") {
          const getProp = (getterFn.properties || []).find(
            (p) => p && p.key && (p.key.name === "get" || p.key.value === "get")
          );
          getterFn = getProp ? (getProp.type === "ObjectMethod" ? getProp : unwrap(getProp.value)) : null;
        }
        if (getterFn && ["ArrowFunctionExpression", "FunctionExpression", "ObjectMethod"].includes(getterFn.type)) {
          counts.predicates += 1;
          if (predicates.length < limits.predicates || nextTarget) {
            const pred = extractPredicateInfo(getterFn, varName, "computed", code);
            if (pred) {
              predicates.push({
                ...pred,
                function_name: nextFunction,
                scope_id: innerScope.id,
                decl_id: varDeclId,
              });
            }
          } else {
            truncated.predicates = true;
          }
        }
      }
    }

    if (node.type === "ReturnStatement") {
      counts.returns += 1;
      const retArg = unwrap(node.argument);
      const innerCall = retArg && retArg.type === "AwaitExpression" ? unwrap(retArg.argument) : retArg;
      let retCallName = null;
      if (innerCall && innerCall.type === "CallExpression") {
        const c = unwrap(innerCall.callee);
        retCallName = c && c.type === "Identifier" ? c.name :
          (c && c.property && (c.property.name || c.property.value)) || null;
      }
      if (returns.length < limits.returns || isTarget(node, sourceOf(code, node, 240), nextTarget)) {
        returns.push({
          source: sourceOf(code, node.argument, 260),
          call_name: retCallName,
          function_name: nextFunction,
          scope_id: innerScope.id,
          line: lineOf(node),
        });
      } else {
        truncated.returns = true;
      }
    }

    const trackAncestor = ["IfStatement", "ConditionalExpression", "LogicalExpression", "SwitchCase"].includes(node.type);
    const resetAncestors = isFunction;
    for (const key of Object.keys(node)) {
      if (key === "loc" || key === "start" || key === "end" || key === "range" ||
        key === "extra" || key === "leadingComments" || key === "trailingComments" ||
        key === "comments" || key === "tokens") continue;
      const child = node[key];
      const baseAnc = resetAncestors ? [] : ancestors;
      const childAncestors = trackAncestor ? baseAnc.concat([{ node, key }]) : baseAnc;
      if (Array.isArray(child)) {
        for (const item of child) {
          if (item && typeof item.type === "string") walk(item, nextFunction, node, key, nextTarget, childAncestors, innerScope);
        }
      } else if (child && typeof child.type === "string") {
        walk(child, nextFunction, node, key, nextTarget, childAncestors, innerScope);
      }
    }
  }

  walk(program);
  return {
    schema_version: 6,
    functions,
    calls,
    assignments,
    declarations,
    returns,
    early_guards: earlyGuards,
    ui_handlers: uiHandlers,
    emits,
    predicates,
    module_imports: moduleImports,
    coverage: {
      limits,
      counts,
      truncated,
      max_line: maxLine,
      target_lines: [...targetLines],
      target_hits: [...targetHits],
      note: "prefix-order traversal with lexical scope/decl identity; truncated flags mean the index is not complete; target_lines are force-included",
    },
  };
}

function analyzeCode(code, url, parser, requestedPath, semanticOptions = {}) {
  const output = {
    url,
    path: requestedPath,
    bytes: Buffer.byteLength(code, "utf8"),
    parse_error: null,
    imports: [],
    callsites: [],
    wrappers: [],
    bases: [],
    semantic: {
      functions: [],
      calls: [],
      assignments: [],
      declarations: [],
      returns: [],
    },
  };
  let ast;
  try {
    ast = parser.parse(code, {
      sourceType: "unambiguous",
      errorRecovery: true,
      allowReturnOutsideFunction: true,
      plugins: [
        "jsx", "typescript", "dynamicImport", "importMeta", "topLevelAwait",
        "decorators-legacy", "classProperties", "classPrivateProperties",
        "classPrivateMethods", "optionalChaining", "nullishCoalescingOperator",
        "objectRestSpread", "logicalAssignment", "numericSeparator",
      ],
    });
  } catch (error) {
    try {
      ast = parser.parse(code, { sourceType: "unambiguous", errorRecovery: true, allowReturnOutsideFunction: true });
    } catch (second) {
      output.parse_error = String(second && second.message || error && error.message || error).slice(0, 500);
      return output;
    }
  }
  const program = ast.program || ast;
  const rootScope = makeScope();
  if (program.body) predeclareBody(rootScope, program.body);

  const wrappers = new Map();
  const wrapperCandidates = [];
  const xhrVars = new Set();
  const baseVars = new Map();
  const internalCalls = new Set();
  const callsites = [];

  function scopeForNode(node, scope, isFunctionRoot = false) {
    if (!node) return scope;
    if (isFunctionRoot) return functionScope(node, scope);
    if (node.type === "BlockStatement") {
      const block = makeScope(scope);
      predeclareBody(block, node.body);
      return block;
    }
    if (node.type === "Program") {
      const block = makeScope(scope);
      predeclareBody(block, node.body);
      return block;
    }
    if (node.type === "CatchClause") {
      const block = makeScope(scope);
      if (node.param && node.param.type === "Identifier") declare(block, node.param.name, { kind: "param" });
      return block;
    }
    return scope;
  }

  function record(callNode, kind, method, urlNode, options) {
    const urlResolved = urlNode ? resolve(urlNode, options.scope) : { value: null, sources: [], unresolved: [] };
    let pathValue = urlResolved.value;
    let base = options.base || null;
    if (options.base) pathValue = joinBase(options.base, pathValue);
    const pathInfo = pathValue ? normalizePath(pathValue) : null;
    const bodyFields = options.bodyNode ? objectEntries(options.bodyNode, code) : null;
    const unresolved = [...(urlResolved.unresolved || [])];
    if (!pathInfo) unresolved.push(`request URL unresolved: ${urlNode ? sourceOfSafe(urlNode) : "missing"}`);
    if (options.bodyNode && !bodyFields) unresolved.push("request body is not an object literal");
    let pathTemplate = pathInfo ? pathInfo.path : null;
    let requestOrigin = null;
    if (pathValue && (String(pathValue).startsWith("http://") || String(pathValue).startsWith("https://"))) {
      try {
        requestOrigin = new URL(String(pathValue)).origin;
      } catch {
        requestOrigin = null;
      }
    }
    if (options.wrapperTemplate) {
      const substituted = substitute(options.wrapperTemplate, options.mapping || {});
      pathTemplate = substituted.text;
      unresolved.push(...substituted.unresolved);
    }
    const condition = buildConditionStack(options.ancestors || [], code);
    const entry = {
      kind,
      method: method || null,
      path_raw: pathValue ? String(pathValue).slice(0, 300) : (urlNode ? sourceOfSafe(urlNode) : null),
      path_template: pathTemplate,
      base_url: base || null,
      request_origin: requestOrigin,
      wrapper: options.wrapper || null,
      line: lineOf(callNode),
      column_start: columnOf(callNode),
      offset_start: callNode.start ?? null,
      offset_end: callNode.end ?? null,
      quote: quoteOf(code, callNode),
      conditions: condition,
      param_sources: collectParams(pathInfo, urlResolved, bodyFields),
      body_fields: bodyFields || [],
      unresolved: [...new Set(unresolved)].slice(0, 20),
      has_url_placeholder: hasPlaceholder(pathTemplate),
      internal: Boolean(options.internal),
    };
    callsites.push(entry);
    if (options.internal && options.wrapperName) {
      internalCalls.add(entry);
    }
    return entry;
  }

  function recordWrapperCall(callNode, calleeName, scope, ancestors) {
    const wrapper = wrappers.get(calleeName);
    if (!wrapper) return false;
    const args = callNode.arguments || [];
    const mapping = {};
    wrapper.params.forEach((param, index) => {
      const arg = args[index];
      mapping[param] = arg ? resolve(arg, scope) : { value: null, sources: [] };
    });
    const wrapperMethod = wrapper.method && wrapper.method.startsWith("{")
      ? (mapping[wrapper.method.slice(1, -1)] && mapping[wrapper.method.slice(1, -1)].value) || null
      : wrapper.method;
    let bodyNode = null;
    if (wrapper.bodyParam && mapping[wrapper.bodyParam]) {
      const index = wrapper.params.indexOf(wrapper.bodyParam);
      bodyNode = args[index] || null;
    }
    for (const inner of wrapper.calls) {
      const substituted = substitute(inner.path_template || "", mapping);
      const pathInfo = normalizePath(substituted.text);
      const bodyFields = bodyNode ? objectEntries(bodyNode, code) : (inner.body_fields || []);
      const params = collectParams(pathInfo, null, bodyFields);
      for (const [name, value] of Object.entries(mapping)) {
        if (value && value.sources) {
          for (const source of value.sources) {
            if (source && source.name === name) params.push(source);
          }
        }
      }
      const entry = {
        kind: "wrapper_call",
        method: wrapperMethod,
        path_raw: substituted.text,
        path_template: pathInfo ? pathInfo.path : substituted.text,
        base_url: wrapper.base || null,
        wrapper: calleeName,
        line: lineOf(callNode),
        column_start: columnOf(callNode),
        offset_start: callNode.start ?? null,
        offset_end: callNode.end ?? null,
        quote: quoteOf(code, callNode),
        conditions: buildConditionStack(ancestors, code),
        param_sources: params,
        body_fields: bodyFields || [],
        unresolved: [...new Set([...substituted.unresolved, ...(inner.unresolved || [])])].slice(0, 20),
        has_url_placeholder: hasPlaceholder(pathInfo ? pathInfo.path : substituted.text),
        internal: false,
      };
      callsites.push(entry);
    }
    return true;
  }

  function analyzeCall(node, scope, ancestors) {
    const callee = unwrap(node.callee);
    if (!callee) return;
    const args = node.arguments || [];

    if (callee.type === "Identifier") {
      if (callee.name === "fetch") {
        const urlArg = args[0];
        let method = "GET";
        let bodyNode = null;
        let base = null;
        if (args[1] && unwrap(args[1]).type === "ObjectExpression") {
          for (const prop of unwrap(args[1]).properties || []) {
            if (!prop.key) continue;
            const key = prop.key.name || prop.key.value;
            if (key === "method") {
              const resolved = resolve(prop.value, scope);
              method = methodFromValue(resolved.value) || resolved.value || null;
            } else if (key === "body") {
              bodyNode = unwrap(prop.value);
              if (bodyNode && bodyNode.type === "CallExpression" &&
                bodyNode.callee && bodyNode.callee.type === "Identifier" &&
                bodyNode.callee.name === "JSON.stringify") {
                bodyNode = unwrap(bodyNode.arguments && bodyNode.arguments[0]);
              }
            }
          }
        }
        record(node, "fetch", method, urlArg, { scope, ancestors, bodyNode, base });
        return;
      }
      if (callee.name === "makeRestApiRequest" || callee.name === "restApiRequest" ||
        callee.name === "makeRestApiRequestWithAuthorization") {
        const method = methodFromValue(resolve(args[1], scope).value);
        record(node, "rest_helper", method, args[2], {
          scope, ancestors, bodyNode: unwrap(args[3] || null), base: "/rest",
        });
        return;
      }
      if (callee.name === "axios" || callee.name === "request" || callee.name === "http") {
        if (args[0] && unwrap(args[0]).type === "ObjectExpression") {
          const config = unwrap(args[0]);
          let urlArg = null;
          let method = null;
          let bodyNode = null;
          let base = null;
          for (const prop of config.properties || []) {
            if (!prop.key) continue;
            const key = prop.key.name || prop.key.value;
            if (key === "url") urlArg = prop.value;
            else if (key === "method") method = methodFromValue(resolve(prop.value, scope).value);
            else if (key === "baseURL") base = resolve(prop.value, scope).value;
            else if (key === "data" || key === "body") bodyNode = unwrap(prop.value);
          }
          record(node, "axios_config", method, urlArg, { scope, ancestors, bodyNode, base });
        }
        return;
      }
      if (callee.name === "sendBeacon") {
        record(node, "beacon", "POST", args[0], { scope, ancestors });
        return;
      }
      if (recordWrapperCall(node, callee.name, scope, ancestors)) return;
      return;
    }

    if (callee.type !== "MemberExpression") return;
    const property = callee.property && (callee.property.name || callee.property.value);
    const objectName = callee.object && callee.object.type === "Identifier" ? callee.object.name : null;
    if (!property) return;

    if (property === "open" && objectName && xhrVars.has(objectName)) {
      const method = methodFromValue(resolve(args[0], scope).value);
      record(node, "xhr", method, args[1], { scope, ancestors });
      return;
    }
    if (property === "sendBeacon" && objectName === "navigator") {
      record(node, "beacon", "POST", args[0], { scope, ancestors });
      return;
    }
    if (property === "ajax" && args[0] && unwrap(args[0]).type === "ObjectExpression") {
      const config = unwrap(args[0]);
      let urlArg = null;
      let method = null;
      let bodyNode = null;
      for (const prop of config.properties || []) {
        if (!prop.key) continue;
        const key = prop.key.name || prop.key.value;
        if (key === "url") urlArg = prop.value;
        else if (key === "method" || key === "type") method = methodFromValue(resolve(prop.value, scope).value);
        else if (key === "data") bodyNode = unwrap(prop.value);
      }
      record(node, "jquery_ajax", method, urlArg, { scope, ancestors, bodyNode });
      return;
    }
    if (REQUEST_PROPS.has(property) && args.length > 0) {
      const object = unwrap(callee.object);
      const base = object && object.type === "Identifier" ? baseVars.get(object.name) || null : null;
      if (property === "request") {
        if (args[0] && unwrap(args[0]).type === "ObjectExpression") {
          const config = unwrap(args[0]);
          let urlArg = null;
          let method = null;
          let bodyNode = null;
          for (const prop of config.properties || []) {
            if (!prop.key) continue;
            const key = prop.key.name || prop.key.value;
            if (key === "url") urlArg = prop.value;
            else if (key === "method") method = methodFromValue(resolve(prop.value, scope).value);
            else if (key === "data" || key === "body") bodyNode = unwrap(prop.value);
          }
          record(node, "client_request", method, urlArg, { scope, ancestors, bodyNode, base });
        }
        return;
      }
      const method = property.toUpperCase();
      const urlResolved = resolve(args[0], scope);
      const textValue = urlResolved.value === null ? "" : String(urlResolved.value);
      if (!textValue) return;
      if (!/^(\/|\.{0,2}\/|https?:\/\/)/.test(textValue)) return;
      const firstSegment = textValue.replace(/^\/+/, "").split(/[/?#]/)[0] || "";
      if (!firstSegment || firstSegment.includes("{") || firstSegment.length < 2) return;
      if (/%7B|%7D/i.test(firstSegment)) return;
      if (/^(arg|out|in|tmp|var|val|key|item|node|event|value|index|i|j|x|y)$/i.test(firstSegment)) {
        return;
      }
      record(node, "client", method, args[0], { scope, ancestors, bodyNode: unwrap(args[1]), base });
    }
  }

  function visit(node, scope, ancestors) {
    if (!node || typeof node.type !== "string") return;
    let current = scope;
    const nextAncestors = ancestors.concat([{ node, key: null }]);
    const isFunction = node.type === "FunctionDeclaration" || node.type === "FunctionExpression" ||
      node.type === "ArrowFunctionExpression" || node.type === "ObjectMethod" || node.type === "ClassMethod";
    if (node.type === "Program") {
      current = scopeForNode(node, scope);
    } else if (isFunction) {
      current = functionScope(node, scope);
    } else if (node.type === "BlockStatement" || node.type === "CatchClause") {
      current = scopeForNode(node, scope);
    }

    if (node.type === "NewExpression" && node.callee && node.callee.type === "Identifier") {
      if (node.callee.name === "XMLHttpRequest" || node.callee.name === "ActiveXObject") {
        const parent = ancestors.length ? ancestors[ancestors.length - 1].node : null;
        if (parent && parent.type === "VariableDeclarator" && parent.id.type === "Identifier") {
          xhrVars.add(parent.id.name);
        }
      }
    }
    if (node.type === "CallExpression") {
      const callee = unwrap(node.callee);
      if (callee && callee.type === "MemberExpression" && callee.property &&
        callee.property.type === "Identifier" && callee.property.name === "create") {
        const object = unwrap(callee.object);
        if (object && object.type === "Identifier" && object.name === "axios" &&
          node.arguments && node.arguments[0] && unwrap(node.arguments[0]).type === "ObjectExpression") {
          for (const prop of unwrap(node.arguments[0]).properties || []) {
            if (prop.key && (prop.key.name === "baseURL" || prop.key.value === "baseURL")) {
              const value = resolve(prop.value, current).value;
              const parent = ancestors.length ? ancestors[ancestors.length - 1].node : null;
              if (parent && parent.type === "VariableDeclarator" && parent.id.type === "Identifier" && value) {
                baseVars.set(parent.id.name, value);
              }
            }
          }
        }
      }
      analyzeCall(node, current, ancestors);
    }

    const keys = Object.keys(node);
    for (const key of keys) {
      if (key === "loc" || key === "start" || key === "end" || key === "range" || key === "extra" ||
        key === "leadingComments" || key === "trailingComments" || key === "comments" || key === "tokens") {
        continue;
      }
      const child = node[key];
      if (Array.isArray(child)) {
        for (const item of child) {
          if (item && typeof item.type === "string") {
            const before = ancestors.concat([{ node, key }]);
            visit(item, current, before);
          }
        }
      } else if (child && typeof child.type === "string") {
        visit(child, current, ancestors.concat([{ node, key }]));
      }
    }
  }

  // First pass: imports, wrappers and XHR/base declarations that need whole-program view.
  function scanForFunctions(node, scope) {
    if (!node || typeof node.type !== "string") return;
    if (node.type === "ImportDeclaration" && node.source) {
      output.imports.push(node.source.value);
    } else if ((node.type === "ExportNamedDeclaration" || node.type === "ExportAllDeclaration") && node.source) {
      output.imports.push(node.source.value);
    } else if (node.type === "CallExpression") {
      const callee = unwrap(node.callee);
      if (callee && callee.type === "Identifier" && (callee.name === "require" || callee.name === "import") &&
        node.arguments && node.arguments[0] && node.arguments[0].type === "StringLiteral") {
        output.imports.push(node.arguments[0].value);
      }
    }
    const keys = ["body", "declaration", "declarations", "expression", "callee", "arguments", "properties",
      "value", "left", "right", "consequent", "alternate", "block", "handler", "finalizer", "init",
      "test", "update", "object", "property", "elements", "params", "id", "key", "cases", "discriminant"];
    for (const key of keys) {
      const child = node[key];
      if (Array.isArray(child)) {
        for (const item of child) if (item && typeof item.type === "string") scanForFunctions(item, scope);
      } else if (child && typeof child.type === "string") {
        scanForFunctions(child, scope);
      }
    }
  }
  scanForFunctions(program, rootScope);

  // Second pass: identify wrapper functions by their request calls.
  function scanWrappers(node, scope) {
    if (!node || typeof node.type !== "string") return;
    let name = null;
    if (node.type === "FunctionDeclaration" && node.id) name = node.id.name;
    if (node.type === "VariableDeclarator" && node.id.type === "Identifier" &&
      node.init && ["FunctionExpression", "ArrowFunctionExpression"].includes(unwrap(node.init).type)) {
      name = node.id.name;
    }
    if (name && !/^[A-Z]/.test(name)) {
      const fn = node.type === "VariableDeclarator" ? unwrap(node.init) : node;
      const bodyText = code.slice(fn.start ?? 0, fn.end ?? 0);
      if (/(fetch\s*\(|axios|XMLHttpRequest|sendBeacon|\.ajax\s*\(|makeRestApiRequest|restApiRequest)/.test(bodyText)) {
        const wrapper = analyzeWrapperFunction(fn, name, scope);
        if (wrapper && (WRAPPER_NAME.test(name) ||
          wrapper.calls.some((call) => hasPlaceholder(call.path_template)))) {
          wrappers.set(name, wrapper);
          wrapperCandidates.push(wrapper);
        }
      }
    }
    for (const key of ["body", "declaration", "declarations", "expression", "callee", "arguments",
      "properties", "value", "left", "right", "consequent", "alternate", "block", "handler",
      "finalizer", "init", "test", "update", "object", "property", "elements", "params", "id",
      "key", "cases", "discriminant"]) {
      const child = node[key];
      if (Array.isArray(child)) for (const item of child) scanWrappers(item, scope);
      else if (child && typeof child.type === "string") scanWrappers(child, scope);
    }
  }

  function analyzeWrapperFunction(fn, name, parentScope) {
    const scope = functionScope(fn, parentScope);
    const params = (fn.params || []).map((param) => {
      if (param.type === "Identifier") return param.name;
      if (param.type === "AssignmentPattern" && param.left && param.left.type === "Identifier") return param.left.name;
      return null;
    }).filter(Boolean);
    const found = [];
    let bodyParam = null;
    let methodPlaceholder = null;
    let base = null;

    function walkInner(node, ancestors) {
      if (!node || typeof node.type !== "string") return;
      if (node.type === "AssignmentExpression" && node.left &&
        node.left.type === "MemberExpression" && node.left.property &&
        node.left.property.type === "Identifier") {
        const key = node.left.property.name;
        let rhs = unwrap(node.right);
        if (rhs && rhs.type === "CallExpression" && rhs.callee && rhs.callee.type === "MemberExpression" &&
          rhs.callee.object && rhs.callee.object.type === "Identifier" && rhs.callee.object.name === "JSON" &&
          rhs.callee.property && rhs.callee.property.name === "stringify") {
          rhs = unwrap(rhs.arguments && rhs.arguments[0]);
        }
        if (key === "body" && rhs && rhs.type === "Identifier" && params.includes(rhs.name)) {
          bodyParam = rhs.name;
        }
      }
      if (node.type === "CallExpression") {
        const callee = unwrap(node.callee);
        if (callee && callee.type === "Identifier" && callee.name === "fetch") {
          const urlResolved = resolve(node.arguments[0], scope);
          let method = "GET";
          let bodyNode = null;
          const opts = objectFor(node.arguments[1], scope);
          if (opts) {
            for (const prop of opts.properties || []) {
              if (!prop.key) continue;
              const key = prop.key.name || prop.key.value;
              if (key === "method") {
                const value = resolve(prop.value, scope);
                if (value.value && value.value.startsWith("{")) methodPlaceholder = value.value.slice(1, -1);
                else method = methodFromValue(value.value) || value.value || "GET";
              } else if (key === "body") {
                bodyNode = unwrap(prop.value);
                if (bodyNode && bodyNode.type === "Identifier" && params.includes(bodyNode.name)) bodyParam = bodyNode.name;
              }
            }
          }
          found.push({
            path_template: urlResolved.value,
            method,
            body_fields: bodyNode ? objectEntries(bodyNode, "") || [] : [],
            unresolved: urlResolved.unresolved,
          });
        } else if (callee && callee.type === "Identifier" &&
          ["makeRestApiRequest", "restApiRequest", "makeRestApiRequestWithAuthorization"].includes(callee.name)) {
          const urlResolved = resolve(node.arguments[2], scope);
          const method = methodFromValue(resolve(node.arguments[1], scope).value) || "GET";
          const bodyNode = unwrap(node.arguments[3] || null);
          if (bodyNode && bodyNode.type === "Identifier" && params.includes(bodyNode.name)) {
            bodyParam = bodyNode.name;
          }
          const joined = urlResolved.value ? joinBase("/rest", urlResolved.value) : null;
          base = "/rest";
          found.push({
            path_template: joined,
            method,
            body_fields: bodyNode ? objectEntries(bodyNode, "") || [] : [],
            unresolved: urlResolved.unresolved,
          });
        } else if (callee && callee.type === "MemberExpression" && callee.property &&
          REQUEST_PROPS.has(callee.property.name)) {
          const property = callee.property.name;
          const urlResolved = resolve(node.arguments[0], scope);
          let method = property === "request" ? null : property.toUpperCase();
          let bodyNode = unwrap(node.arguments[1]);
          if (property === "request" && node.arguments[0] && unwrap(node.arguments[0]).type === "ObjectExpression") {
            for (const prop of unwrap(node.arguments[0]).properties || []) {
              if (!prop.key) continue;
              const key = prop.key.name || prop.key.value;
              if (key === "url") continue;
              if (key === "method") method = methodFromValue(resolve(prop.value, scope).value);
              if (key === "data") bodyNode = unwrap(prop.value);
            }
          }
          if (bodyNode && bodyNode.type === "Identifier" && params.includes(bodyNode.name)) bodyParam = bodyNode.name;
          const object = unwrap(callee.object);
          if (object && object.type === "Identifier") base = baseVars.get(object.name) || base;
          found.push({
            path_template: urlResolved.value,
            method,
            body_fields: bodyNode ? objectEntries(bodyNode, "") || [] : [],
            unresolved: urlResolved.unresolved,
          });
        }
      }
      for (const key of ["body", "declarations", "expression", "argument", "callee", "arguments", "properties", "value",
        "left", "right", "consequent", "alternate", "block", "handler", "finalizer", "init",
        "test", "update", "object", "property", "elements", "params"]) {
        const child = node[key];
        if (Array.isArray(child)) for (const item of child) walkInner(item, ancestors);
        else if (child && typeof child.type === "string") walkInner(child, ancestors);
      }
    }
    walkInner(fn.body, []);
    if (!found.length) return null;
    return {
      name,
      params,
      calls: found.map((call) => ({
        path_template: call.path_template,
        method: call.method,
        body_fields: call.body_fields,
        unresolved: call.unresolved || [],
      })),
      bodyParam,
      method: methodPlaceholder ? `{${methodPlaceholder}}` : found[0].method,
      base,
      line: lineOf(fn),
    };
  }
  scanWrappers(program, rootScope);
  for (const wrapper of wrappers.values()) {
    output.bases.push({ name: wrapper.name, base_url: wrapper.base || null });
    if (wrapper.base) baseVars.set(wrapper.name, wrapper.base);
  }

  visit(program, rootScope, []);

  // Report wrapper definitions as evidence, not as extra request calls.
  output.wrappers = wrapperCandidates.map((wrapper) => ({
    name: wrapper.name,
    params: wrapper.params,
    method: wrapper.method,
    base_url: wrapper.base || null,
    line: wrapper.line,
    calls: wrapper.calls,
  }));
  output.bases = [...baseVars.entries()].map(([name, base]) => ({ name, base_url: base }));

  const seen = new Set();
  output.callsites = callsites.filter((entry) => {
    const key = `${entry.kind}|${entry.method}|${entry.path_template}|${entry.line}|${entry.column_start}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).slice(0, 500);
  output.semantic = collectSemantic(program, code, semanticOptions);
  return output;
}

async function main() {
  const args = process.argv.slice(2);
  let manifestPath = null;
  let outPath = null;
  for (let index = 0; index < args.length; index += 1) {
    if (args[index] === "--manifest") manifestPath = args[index + 1];
    if (args[index] === "--out") outPath = args[index + 1];
  }
  if (!manifestPath) {
    console.error("usage: node index.mjs --manifest manifest.json [--out result.json]");
    process.exit(2);
  }
  const parser = await loadParser();
  if (!parser) {
    const error = { error: "babel_parser_missing", hint: "npm install in demo/js-analysis" };
    if (outPath) fs.writeFileSync(outPath, JSON.stringify(error), "utf8");
    else console.log(JSON.stringify(error));
    process.exit(3);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8").replace(/^\uFEFF/, ""));
  const files = Array.isArray(manifest.files) ? manifest.files : [];
  const results = [];
  for (const file of files) {
    let code = "";
    try {
      code = fs.readFileSync(file.path, "utf8");
    } catch (error) {
      results.push({ url: file.url, path: file.path, bytes: 0, parse_error: `read failed: ${error.message}`,
        imports: [], callsites: [], wrappers: [], bases: [] });
      continue;
    }
    try {
      results.push(analyzeCode(code, file.url || file.path, parser, file.path, {
        target_lines: file.target_lines || [],
        target_symbols: file.target_symbols || [],
      }));
    } catch (error) {
      results.push({ url: file.url, path: file.path, bytes: Buffer.byteLength(code, "utf8"),
        parse_error: String(error && error.message || error).slice(0, 500),
        imports: [], callsites: [], wrappers: [], bases: [] });
    }
  }
  const payload = {
    schema_version: 1,
    generated_at: new Date().toISOString(),
    files: results,
    stats: {
      files: results.length,
      callsites: results.reduce((sum, item) => sum + item.callsites.length, 0),
      parse_errors: results.filter((item) => item.parse_error).length,
    },
  };
  const text = JSON.stringify(payload);
  if (outPath) fs.writeFileSync(outPath, text, "utf8");
  else process.stdout.write(text);
}

main().catch((error) => {
  console.error(String(error && error.stack || error));
  process.exit(1);
});
