import { defineConfig } from "hardhat/config";
import toolbox from "@nomicfoundation/hardhat-toolbox-mocha-ethers";
import hardhatNode from "./node_modules/hardhat/dist/src/internal/builtin-plugins/node/index.js";

export default defineConfig({
    plugins: [toolbox, hardhatNode],
    solidity: { version: "0.8.19" },
    typechain: { dontOverrideCompile: true },
    paths: {
        sources: "./contracts_v2",
        tests: { mocha: "./test_v2" },
        artifacts: "./artifacts_v2",
        cache: "./cache/v2",
    },
});
