/**
 * Lightweight JSON Schema checks for tool arguments.
 *
 * No third-party validator is required. `validateArguments` covers the
 * keywords tool schemas normally use: `type` (single or list), `enum`,
 * `const`, object `properties` / `required` / `additionalProperties`, array
 * `items` / length / uniqueness, string length / `pattern`, numeric bounds /
 * `multipleOf`, and `allOf` / `anyOf` / `oneOf` / `not`. Unknown annotation
 * keywords (`title`, `description`, `$schema`, ...) are ignored. Passing a
 * callable as `argumentValidator` to a verifier replaces this default with an
 * application's own validator.
 */

import { jsonDigest } from "../canonical.js";
import { Malformed } from "../errors.js";

export type ArgumentValidator = (
  args: Record<string, unknown>,
  schema: Record<string, unknown>,
) => void;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function typeOk(value: unknown, expected: string): boolean {
  switch (expected) {
    case "object":
      return isPlainObject(value);
    case "array":
      return Array.isArray(value);
    case "string":
      return typeof value === "string";
    case "boolean":
      return typeof value === "boolean";
    case "null":
      return value === null;
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    default:
      return false;
  }
}

function jsonEqual(left: unknown, right: unknown): boolean {
  if (typeof left === "boolean" || typeof right === "boolean") {
    return typeof left === typeof right && left === right;
  }
  if (typeof left === "number" && typeof right === "number") {
    return left === right;
  }
  if (Array.isArray(left) && Array.isArray(right)) {
    return left.length === right.length && left.every((item, i) => jsonEqual(item, right[i]));
  }
  if (isPlainObject(left) && isPlainObject(right)) {
    const leftKeys = Object.keys(left);
    const rightKeys = Object.keys(right);
    if (leftKeys.length !== rightKeys.length || !leftKeys.every((key) => key in right)) {
      return false;
    }
    return leftKeys.every((key) => jsonEqual(left[key], right[key]));
  }
  if (left === null || right === null) {
    return left === right;
  }
  return typeof left === typeof right && left === right;
}

function fail(path: string, message: string): never {
  throw new Malformed(`arguments at ${path}: ${message}`);
}

function validate(value: unknown, schema: unknown, path: string): void {
  if (typeof schema === "boolean") {
    if (!schema) {
      fail(path, "is not allowed by the schema");
    }
    return;
  }
  if (!isPlainObject(schema)) {
    fail(path, "has a schema that is not an object");
  }
  if (Object.prototype.hasOwnProperty.call(schema, "const") && !jsonEqual(value, schema.const)) {
    fail(path, "does not equal the required const value");
  }
  if (Object.prototype.hasOwnProperty.call(schema, "enum")) {
    const options = schema.enum;
    if (!Array.isArray(options) || !options.some((item) => jsonEqual(value, item))) {
      fail(path, "is not one of the allowed enum values");
    }
  }
  if (Object.prototype.hasOwnProperty.call(schema, "type")) {
    const raw = schema.type;
    let allowed: string[];
    if (typeof raw === "string") {
      allowed = [raw];
    } else if (Array.isArray(raw) && raw.every((item) => typeof item === "string")) {
      allowed = raw as string[];
    } else {
      fail(path, "has an invalid type keyword");
    }
    if (!allowed.some((item) => typeOk(value, item))) {
      fail(path, `must be of type ${allowed.join(" or ")}`);
    }
  }
  if (Array.isArray(schema.allOf)) {
    for (const item of schema.allOf) {
      validate(value, item, path);
    }
  }
  if (Object.prototype.hasOwnProperty.call(schema, "anyOf")) {
    const options = schema.anyOf;
    if (!Array.isArray(options) || options.length === 0) {
      fail(path, "has an invalid anyOf keyword");
    }
    if (!options.some((item) => passes(value, item, path))) {
      fail(path, "does not match any allowed schema");
    }
  }
  if (Object.prototype.hasOwnProperty.call(schema, "oneOf")) {
    const options = schema.oneOf;
    if (!Array.isArray(options) || options.length === 0) {
      fail(path, "has an invalid oneOf keyword");
    }
    if (options.filter((item) => passes(value, item, path)).length !== 1) {
      fail(path, "must match exactly one allowed schema");
    }
  }
  if (Object.prototype.hasOwnProperty.call(schema, "not") && passes(value, schema.not, path)) {
    fail(path, "matches a disallowed schema");
  }
  if (typeof value === "string") {
    if (typeof schema.minLength === "number" && value.length < schema.minLength) {
      fail(path, `must be at least ${schema.minLength} characters`);
    }
    if (typeof schema.maxLength === "number" && value.length > schema.maxLength) {
      fail(path, `must be at most ${schema.maxLength} characters`);
    }
    if (typeof schema.pattern === "string") {
      let pattern: RegExp;
      try {
        pattern = new RegExp(schema.pattern);
      } catch (err) {
        throw new Malformed(`schema at ${path} has an invalid pattern: ${String(err)}`);
      }
      if (!pattern.test(value)) {
        fail(path, "does not match the required pattern");
      }
    } else if (Object.prototype.hasOwnProperty.call(schema, "pattern")) {
      fail(path, "has an invalid pattern keyword");
    }
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    if (typeof schema.minimum === "number" && value < schema.minimum) {
      fail(path, `must be >= ${schema.minimum}`);
    }
    if (typeof schema.maximum === "number" && value > schema.maximum) {
      fail(path, `must be <= ${schema.maximum}`);
    }
    if (typeof schema.exclusiveMinimum === "number" && value <= schema.exclusiveMinimum) {
      fail(path, `must be > ${schema.exclusiveMinimum}`);
    }
    if (typeof schema.exclusiveMaximum === "number" && value >= schema.exclusiveMaximum) {
      fail(path, `must be < ${schema.exclusiveMaximum}`);
    }
    if (Object.prototype.hasOwnProperty.call(schema, "multipleOf")) {
      const step = schema.multipleOf;
      if (typeof step !== "number" || step <= 0) {
        fail(path, "has an invalid multipleOf keyword");
      }
      const quotient = value / step;
      if (Math.abs(quotient - Math.round(quotient)) > 1e-9) {
        fail(path, `must be a multiple of ${step}`);
      }
    }
  }
  if (Array.isArray(value)) {
    if (typeof schema.minItems === "number" && value.length < schema.minItems) {
      fail(path, `must contain at least ${schema.minItems} items`);
    }
    if (typeof schema.maxItems === "number" && value.length > schema.maxItems) {
      fail(path, `must contain at most ${schema.maxItems} items`);
    }
    if (schema.uniqueItems === true) {
      for (let i = 0; i < value.length; i += 1) {
        if (value.slice(0, i).some((other) => jsonEqual(other, value[i]))) {
          fail(path, "must contain unique items");
        }
      }
    }
    const items = schema.items;
    if (isPlainObject(items) || typeof items === "boolean") {
      value.forEach((item, index) => validate(item, items, `${path}[${index}]`));
    } else if (Array.isArray(items)) {
      for (let i = 0; i < Math.min(items.length, value.length); i += 1) {
        validate(value[i], items[i], `${path}[${i}]`);
      }
    }
  }
  if (isPlainObject(value)) {
    if (schema.properties !== undefined && !isPlainObject(schema.properties)) {
      fail(path, "has an invalid properties keyword");
    }
    const props = isPlainObject(schema.properties) ? schema.properties : {};
    if (schema.required !== undefined) {
      if (
        !Array.isArray(schema.required) ||
        !schema.required.every((key) => typeof key === "string")
      ) {
        fail(path, "has an invalid required keyword");
      }
      for (const key of schema.required as string[]) {
        if (!(key in value)) {
          fail(path, `is missing required parameter '${key}'`);
        }
      }
    }
    for (const [key, item] of Object.entries(value)) {
      const childPath = `${path}.${key}`;
      if (key in props) {
        validate(item, props[key], childPath);
        continue;
      }
      const additional =
        Object.prototype.hasOwnProperty.call(schema, "additionalProperties")
          ? schema.additionalProperties
          : true;
      if (additional === false) {
        fail(childPath, "is an unexpected parameter");
      }
      if (isPlainObject(additional)) {
        validate(item, additional, childPath);
      }
    }
  }
}

function passes(value: unknown, schema: unknown, path: string): boolean {
  try {
    validate(value, schema, path);
    return true;
  } catch {
    return false;
  }
}

/** Throw `Malformed` when `args` violates `schema`. */
export function validateArguments(
  args: Record<string, unknown>,
  schema: Record<string, unknown>,
): void {
  if (!isPlainObject(args)) {
    throw new Malformed("function arguments must be a JSON object");
  }
  if (!isPlainObject(schema)) {
    throw new Malformed("function schema must be a JSON object");
  }
  validate(args, schema, "$");
}

// Re-export so a custom validator can compare JSON values the same way.
export { jsonDigest };
