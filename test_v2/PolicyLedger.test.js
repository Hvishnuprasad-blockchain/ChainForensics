import { expect } from "chai";
import { network } from "hardhat";

describe("PolicyLedger and disposable guardian", function () {
    let ethers, admin, writer, guardian, guest, ledger;
    const word = (byte) => "0x" + byte.repeat(32);
    const zero = word("00");
    const genesis = [0, zero, zero];
    const identity = [1, word("11"), word("22")];
    const evidence = [1, word("33"), word("44")];

    beforeEach(async function () {
        ({ ethers } = await network.connect());
        [admin, writer, guardian, guest] = await ethers.getSigners();
        ledger = await ethers.deployContract("PolicyLedger", [admin.address, writer.address, 1]);
    });

    it("commits both SHA-512 words and the enrolled writer in the canonical event", async function () {
        await expect(ledger.connect(writer).anchor(1, identity, genesis, evidence))
            .to.emit(ledger, "DecisionAnchored").withArgs(1, writer.address, identity, genesis, evidence);
        expect(await ledger.head()).to.deep.equal([1n, ...evidence.slice(1)]);
    });
    for (const role of ["admin", "guardian", "guest"]) {
        it(`rejects the ${role} as a ledger writer`, async function () {
            const actor = { admin, guardian, guest }[role];
            await expect(ledger.connect(actor).anchor(1, identity, genesis, evidence))
                .to.be.revertedWithCustomError(ledger, "Unauthorized");
        });
    }
    for (const [name, next, previous] of [
        ["skipped position", 2, genesis],
        ["wrong genesis digest", 1, [0, zero, word("11")]],
    ]) {
        it(`rejects ${name}`, async function () {
            await expect(ledger.connect(writer).anchor(next, identity, previous, evidence))
                .to.be.revertedWithCustomError(ledger, "UnexpectedHead");
        });
    }
    it("rejects duplicate full identities while allowing a distinct low word", async function () {
        await ledger.connect(writer).anchor(1, identity, genesis, evidence);
        await expect(ledger.connect(writer).anchor(2, identity, evidence, evidence))
            .to.be.revertedWithCustomError(ledger, "DuplicateIdentity");
        await ledger.connect(writer).anchor(2, [1, identity[1], word("ab")], evidence, [1, evidence[1], word("cd")]);
        expect(await ledger.position()).to.equal(2);
    });
    it("rejects mismatched algorithm and rejects a nonzero low word for SHA-256", async function () {
        await expect(ledger.connect(writer).anchor(1, identity, genesis, [2, evidence[1], zero]))
            .to.be.revertedWithCustomError(ledger, "InvalidDigest");
        const narrow = await ethers.deployContract("PolicyLedger", [admin.address, writer.address, 2]);
        await expect(narrow.connect(writer).anchor(1, [2, identity[1], zero], genesis, [2, evidence[1], evidence[2]]))
            .to.be.revertedWithCustomError(narrow, "InvalidDigest");
        await narrow.connect(writer).anchor(1, [2, identity[1], zero], genesis, [2, evidence[1], zero]);
    });
    it("requires separate, nonzero enrolled roles", async function () {
        const factory = await ethers.getContractFactory("PolicyLedger");
        await expect(factory.deploy(admin.address, admin.address, 1)).to.be.revertedWithCustomError(factory, "InvalidEnrollment");
        await expect(factory.deploy(admin.address, ethers.ZeroAddress, 1)).to.be.revertedWithCustomError(factory, "InvalidEnrollment");
    });
    it("restricts pause to guardian and unpause to ADMIN", async function () {
        const fixture = await ethers.deployContract("V9PauseFixture", [admin.address, guardian.address]);
        await expect(fixture.connect(guest).pause()).to.be.revertedWithCustomError(fixture, "Unauthorized");
        await expect(fixture.connect(admin).pause()).to.be.revertedWithCustomError(fixture, "Unauthorized");
        await expect(fixture.connect(guardian).pause()).to.emit(fixture, "PauseChanged").withArgs(guardian.address, true);
        await expect(fixture.connect(guardian).unpause()).to.be.revertedWithCustomError(fixture, "Unauthorized");
        await expect(fixture.connect(admin).unpause()).to.emit(fixture, "PauseChanged").withArgs(admin.address, false);
        expect(await fixture.paused()).to.equal(false);
    });
});
