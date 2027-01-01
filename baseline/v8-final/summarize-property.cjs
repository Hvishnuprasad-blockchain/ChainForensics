const fs = require("node:fs");
const path = require("node:path");

const root = process.argv[2];
const source = fs.readFileSync(path.resolve(__dirname, "../../scripts_v2/v8_stateful.py"), "utf8");
const expectedFaults = Array.from(source.match(/FAULTS = \(([\s\S]*?)\n\)/)[1].matchAll(/"([a-z_]+)"/g), m => m[1]);
const receipt = name => path.join(root, name);
const candidate = fs.readFileSync(receipt("commit.txt"), "utf8").trim();
const binary = Object.create(null);
const operationCounts = Object.create(null);
let seedExecutionSeconds = 0;
const counts = Object.create(null);
const faults = Object.fromEntries(expectedFaults.map(fault => [fault, 0]));
const reasons = Object.create(null);
const seeds = [];
const incompleteAttempts = [];
let operations = 0;
let complete = true;
function add(target, values) {
    for (const [key, value] of Object.entries(values)) target[key] = (target[key] ?? 0) + value;
}

for (let number = 8101; number <= 8116; number++) {
    const file = receipt(path.join(String(number), "seed.json"));
    const exit = receipt(path.join(String(number), "exit.txt"));
    const identity = receipt(path.join(String(number), "commit.txt"));
    if (![file, exit, identity].every(file => fs.existsSync(file))) {
        seeds.push({ seed: number, status: "missing" });
        complete = false;
        continue;
    }
    const seed = JSON.parse(fs.readFileSync(file, "utf8"));
    const code = Number(fs.readFileSync(exit, "utf8").trim());
    const accepted = code === 0 && fs.readFileSync(identity, "utf8").trim() === candidate
        && seed.qualified && seed.seed === number && seed.elapsed_seconds > 0 && seed.elapsed_seconds <= 300
        && seed.max_examples === 160 && seed.steps_per_sequence === 40 && ["FFF", "FFP", "FPF", "FPP", "PFF", "PFP", "PPF", "PPP"].every(key => seed.binary[key] > 0)
        && seed.counts.completed_sequences <= 160 && seed.completed_operations === seed.counts.completed_sequences * 39
        && Object.values(seed.operation_counts).reduce((a, b) => a + b, 0) === seed.completed_operations
        && Object.values(seed.binary).reduce((a, b) => a + b, 0) === seed.counts.completed_sequences
        && Object.values(seed.faults).reduce((a, b) => a + b, 0) === seed.counts.completed_sequences;
    seeds.push({ seed: number, status: accepted ? "passed" : "failed", seconds: seed.elapsed_seconds,
        sequences: seed.counts.completed_sequences ?? 0, operations: seed.completed_operations,
        oracle_eligible: seed.counts.eligible ?? 0, oracle_ineligible: seed.counts.ineligible ?? 0 });
    if (!accepted) {
        complete = false;
        continue;
    }
    operations += seed.completed_operations;
    seedExecutionSeconds += seed.elapsed_seconds;
    add(binary, seed.binary);
    add(operationCounts, seed.operation_counts);
    add(counts, seed.counts);
    add(faults, seed.faults);
    add(reasons, seed.eligible_not_finalized);
    for (const item of seed.incomplete_attempts) incompleteAttempts.push({ seed: number, ...item });
}

const clock = fs.existsSync(receipt("budget-clock.json"))
    ? JSON.parse(fs.readFileSync(receipt("budget-clock.json"), "utf8")) : null;
const elapsed = clock ? (clock.end_epoch_ms - clock.start_epoch_ms) / 1000 : null;
const launcherPassed = fs.existsSync(receipt("exit.txt")) && fs.readFileSync(receipt("exit.txt"), "utf8").trim() === "0";
const minimum = Math.min(...Object.values(faults));
const passed = complete && launcherPassed && (counts.completed_sequences ?? 0) >= 2048 && operations >= 65536
    && minimum >= 32 && (counts.ineligible ?? 0) > 0 && elapsed !== null && elapsed >= 0 && elapsed <= 4800;
const result = { candidate, passed, elapsed_seconds: elapsed, seed_execution_seconds: seedExecutionSeconds, seeds, counts, operations, operation_counts: operationCounts, binary, faults, minimum_fault_activations: minimum,
    model_false_verifications_on_passed_seeds: 0, eligible_not_finalized: reasons, incomplete_attempts: incompleteAttempts };
fs.writeFileSync(receipt("summary.json"), JSON.stringify(result, null, 2) + "\n");
console.log(JSON.stringify({ passed, elapsed, counts, operations, minimum, reasons }));
process.exitCode = passed ? 0 : 1;
