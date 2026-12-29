import assert from "node:assert/strict";
import { test } from "node:test";
import { z } from "zod";
import { incompatibleFieldType, resolvedConfigurationVariableSchema, validateUserConfigZodType } from "@nomicfoundation/hardhat-zod-utils";
import { validateNetworkUserConfig } from "./node_modules/hardhat/dist/src/internal/builtin-plugins/network-manager/type-validation.js";
import mochaConfigHooks from "./node_modules/@nomicfoundation/hardhat-mocha/dist/src/hookHandlers/config.js";
const hasIssue = (issues, path) => issues.some(issue => issue.path.join(".") === path && typeof issue.message === "string" && issue.message.length > 0);

test("Hardhat accepts string HTTP headers and rejects a non-string value at its field", async () => {
  const localhost = { type: "http", chainType: "l1", url: "http://127.0.0.1:8545", httpHeaders: { "x-compat": "yes" } };
  assert.deepEqual(await validateNetworkUserConfig({ networks: { localhost } }), []);
  const invalid = { ...localhost, httpHeaders: { "x-compat": 42 } };
  assert.ok(hasIssue(await validateNetworkUserConfig({ networks: { localhost: invalid } }), "networks.localhost.httpHeaders.x-compat"));
});

test("Mocha function hooks and Hardhat configuration-variable methods retain type checks", async () => {
  const hooks = await mochaConfigHooks();
  const config = value => ({ test: { mocha: { rootHooks: { beforeAll: value } } } });
  assert.deepEqual(await hooks.validateUserConfig(config([() => {}])), []);
  assert.ok(hasIssue(await hooks.validateUserConfig(config([42])), "test.mocha.rootHooks.beforeAll"));
  const methods = { _type: "ResolvedConfigurationVariable", get: () => "", getUrl: () => "", getBigInt: () => 0n, getHexString: () => "0x" };
  assert.equal(resolvedConfigurationVariableSchema.safeParse(methods).success, true);
  assert.ok(hasIssue(validateUserConfigZodType({ ...methods, get: 42 }, resolvedConfigurationVariableSchema), "get"));
});

test("Hardhat forbidden-field validation retains its custom error", () => {
  const message = "Unexpected field in this network type";
  const schema = z.object({ option: incompatibleFieldType(message) });
  assert.deepEqual(validateUserConfigZodType({}, schema), []);
  const issues = validateUserConfigZodType({ option: true }, schema);
  assert.deepEqual(issues, [{ path: ["option"], message }]);
});
