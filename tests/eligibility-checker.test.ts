import { describe, it, expect, beforeEach } from "vitest";
import { uintCV, bufferCV, stringAsciiCV, principalCV } from "@stacks/transactions";
import { Buffer } from 'node:buffer';

const ERR_NOT_AUTHORIZED = 500;
const ERR_INVALID_TOKEN_ID = 501;
const ERR_INVALID_PROOF_HASH = 502;
const ERR_INVALID_PUBLIC_SIGNAL = 503;
const ERR_INVALID_ELIGIBILITY_TYPE = 504;
const ERR_TOKEN_NOT_FOUND = 505;
const ERR_COMMITMENT_NOT_FOUND = 506;
const ERR_VERIFICATION_FAILED = 507;
const ERR_OWNER_MISMATCH = 508;
const ERR_TOKEN_REVOKED = 509;
const ERR_INVALID_THRESHOLD = 510;
const ERR_INVALID_EXPIRY = 511;
const ERR_MAX_VERIFICATIONS_EXCEEDED = 514;
const ERR_INVALID_METADATA = 516;
const ERR_INVALID_STATUS = 517;
const ERR_INVALID_BLOCK_HEIGHT = 520;

interface EligibilityMetadata {
  eligibilityType: string;
  threshold: number;
  expiry: number;
  status: boolean;
  verifier: string;
}

interface VerificationHistory {
  verificationId: number;
  tokenId: number;
  verifier: string;
  timestamp: number;
  result: boolean;
}

interface Result<T> {
  ok: boolean;
  value: T | number;
}

class EligibilityCheckerMock {
  state: {
    nextVerificationId: number;
    maxVerificationsPerToken: number;
    verificationFee: number;
    adminPrincipal: string;
    eligibilityMetadata: Map<number, EligibilityMetadata>;
    verificationHistory: Map<number, VerificationHistory>;
    verificationCounts: Map<number, number>;
  } = {
    nextVerificationId: 0,
    maxVerificationsPerToken: 100,
    verificationFee: 500,
    adminPrincipal: "ST1ADMIN",
    eligibilityMetadata: new Map(),
    verificationHistory: new Map(),
    verificationCounts: new Map(),
  };
  blockHeight: number = 100;
  caller: string = "ST1CALLER";
  stxTransfers: Array<{ amount: number; from: string; to: string }> = [];
  mockedTokenOwners: Map<number, string> = new Map();
  mockedCommitments: Map<number, { proofHash: Buffer }> = new Map();
  mockedRevokedTokens: Set<number> = new Set();
  mockedVerifyCommitment: (tokenId: number, proofHash: Buffer, signature: Buffer) => boolean = () => true;

  constructor() {
    this.reset();
  }

  reset() {
    this.state = {
      nextVerificationId: 0,
      maxVerificationsPerToken: 100,
      verificationFee: 500,
      adminPrincipal: "ST1ADMIN",
      eligibilityMetadata: new Map(),
      verificationHistory: new Map(),
      verificationCounts: new Map(),
    };
    this.blockHeight = 100;
    this.caller = "ST1CALLER";
    this.stxTransfers = [];
    this.mockedTokenOwners.clear();
    this.mockedCommitments.clear();
    this.mockedRevokedTokens.clear();
    this.mockedVerifyCommitment = () => true;
  }

  mockTokenOwner(tokenId: number, owner: string) {
    this.mockedTokenOwners.set(tokenId, owner);
  }

  mockCommitment(tokenId: number, proofHash: Buffer) {
    this.mockedCommitments.set(tokenId, { proofHash });
  }

  mockRevoked(tokenId: number) {
    this.mockedRevokedTokens.add(tokenId);
  }

  mockVerificationFailure() {
    this.mockedVerifyCommitment = () => false;
  }

  getEligibilityMetadata(tokenId: number): Result<EligibilityMetadata | null> {
    return { ok: true, value: this.state.eligibilityMetadata.get(tokenId) || null };
  }

  getVerificationHistory(verificationId: number): Result<VerificationHistory | null> {
    return { ok: true, value: this.state.verificationHistory.get(verificationId) || null };
  }

  getVerificationCount(tokenId: number): Result<number> {
    return { ok: true, value: this.state.verificationCounts.get(tokenId) || 0 };
  }

  setAdminPrincipal(newAdmin: string): Result<boolean> {
    if (this.caller !== this.state.adminPrincipal) return { ok: false, value: ERR_NOT_AUTHORIZED };
    this.state.adminPrincipal = newAdmin;
    return { ok: true, value: true };
  }

  setMaxVerificationsPerToken(newMax: number): Result<boolean> {
    if (this.caller !== this.state.adminPrincipal) return { ok: false, value: ERR_NOT_AUTHORIZED };
    if (newMax <= 0) return { ok: false, value: ERR_INVALID_THRESHOLD };
    this.state.maxVerificationsPerToken = newMax;
    return { ok: true, value: true };
  }

  setVerificationFee(newFee: number): Result<boolean> {
    if (this.caller !== this.state.adminPrincipal) return { ok: false, value: ERR_NOT_AUTHORIZED };
    if (newFee < 0) return { ok: false, value: ERR_INVALID_THRESHOLD };
    this.state.verificationFee = newFee;
    return { ok: true, value: true };
  }

  addEligibilityMetadata(
    tokenId: number,
    eligibilityType: string,
    threshold: number,
    expiry: number,
    verifier: string
  ): Result<boolean> {
    if (this.caller !== this.state.adminPrincipal) return { ok: false, value: ERR_NOT_AUTHORIZED };
    if (tokenId <= 0) return { ok: false, value: ERR_INVALID_TOKEN_ID };
    if (!["age", "credit", "qualification"].includes(eligibilityType)) return { ok: false, value: ERR_INVALID_ELIGIBILITY_TYPE };
    if (threshold <= 0) return { ok: false, value: ERR_INVALID_THRESHOLD };
    if (expiry < this.blockHeight) return { ok: false, value: ERR_INVALID_EXPIRY };
    this.state.eligibilityMetadata.set(tokenId, {
      eligibilityType,
      threshold,
      expiry,
      status: true,
      verifier,
    });
    return { ok: true, value: true };
  }

  checkEligibility(
    tokenId: number,
    proofHash: Buffer,
    publicSignal: number,
    signature: Buffer
  ): Result<boolean> {
    const owner = this.mockedTokenOwners.get(tokenId);
    if (!owner) return { ok: false, value: ERR_TOKEN_NOT_FOUND };
    const commitment = this.mockedCommitments.get(tokenId);
    if (!commitment) return { ok: false, value: ERR_COMMITMENT_NOT_FOUND };
    const metadata = this.state.eligibilityMetadata.get(tokenId);
    if (!metadata) return { ok: false, value: ERR_INVALID_METADATA };
    const revoked = this.mockedRevokedTokens.has(tokenId);
    const currentCount = this.state.verificationCounts.get(tokenId) || 0;
    if (this.caller !== owner) return { ok: false, value: ERR_OWNER_MISMATCH };
    if (revoked) return { ok: false, value: ERR_TOKEN_REVOKED };
    if (currentCount >= this.state.maxVerificationsPerToken) return { ok: false, value: ERR_MAX_VERIFICATIONS_EXCEEDED };
    if (proofHash.length !== 32) return { ok: false, value: ERR_INVALID_PROOF_HASH };
    if (publicSignal <= 0) return { ok: false, value: ERR_INVALID_PUBLIC_SIGNAL };
    if (!metadata.status) return { ok: false, value: ERR_INVALID_STATUS };
    if (metadata.expiry < this.blockHeight) return { ok: false, value: ERR_INVALID_EXPIRY };
    if (this.blockHeight < this.blockHeight) return { ok: false, value: ERR_INVALID_BLOCK_HEIGHT };
    const verified = this.mockedVerifyCommitment(tokenId, proofHash, signature);
    if (!verified) return { ok: false, value: ERR_VERIFICATION_FAILED };
    if (publicSignal < metadata.threshold) return { ok: false, value: ERR_INVALID_PUBLIC_SIGNAL };
    this.stxTransfers.push({ amount: this.state.verificationFee, from: this.caller, to: this.state.adminPrincipal });
    const nextId = this.state.nextVerificationId;
    this.state.verificationHistory.set(nextId, {
      verificationId: nextId,
      tokenId,
      verifier: this.caller,
      timestamp: this.blockHeight,
      result: true,
    });
    this.state.verificationCounts.set(tokenId, currentCount + 1);
    this.state.nextVerificationId++;
    return { ok: true, value: true };
  }

  getVerificationStatus(tokenId: number): Result<boolean> {
    const count = this.state.verificationCounts.get(tokenId) || 0;
    return { ok: true, value: count > 0 };
  }

  disableMetadata(tokenId: number): Result<boolean> {
    const metadata = this.state.eligibilityMetadata.get(tokenId);
    if (!metadata) return { ok: false, value: ERR_INVALID_METADATA };
    if (this.caller !== this.state.adminPrincipal) return { ok: false, value: ERR_NOT_AUTHORIZED };
    this.state.eligibilityMetadata.set(tokenId, { ...metadata, status: false });
    return { ok: true, value: true };
  }
}

describe("EligibilityChecker", () => {
  let contract: EligibilityCheckerMock;

  beforeEach(() => {
    contract = new EligibilityCheckerMock();
    contract.reset();
  });

  it("adds eligibility metadata successfully", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.addEligibilityMetadata(1, "age", 18, 200, "ST1VERIFIER");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const metadata = contract.getEligibilityMetadata(1).value as EligibilityMetadata | null;
    expect(metadata?.eligibilityType).toBe("age");
    expect(metadata?.threshold).toBe(18);
    expect(metadata?.expiry).toBe(200);
    expect(metadata?.status).toBe(true);
    expect(metadata?.verifier).toBe("ST1VERIFIER");
  });

  it("rejects adding metadata by non-admin", () => {
    contract.caller = "ST2NONADMIN";
    const result = contract.addEligibilityMetadata(1, "age", 18, 200, "ST1VERIFIER");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });

  it("rejects invalid eligibility type", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.addEligibilityMetadata(1, "invalid", 18, 200, "ST1VERIFIER");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_ELIGIBILITY_TYPE);
  });

  it("rejects invalid threshold", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.addEligibilityMetadata(1, "age", 0, 200, "ST1VERIFIER");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_THRESHOLD);
  });

  it("rejects invalid expiry", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.addEligibilityMetadata(1, "age", 18, 50, "ST1VERIFIER");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_EXPIRY);
  });

  it("verifies eligibility successfully", () => {
    contract.caller = "ST1ADMIN";
    contract.addEligibilityMetadata(1, "age", 18, 200, "ST1VERIFIER");
    contract.caller = "ST1OWNER";
    contract.mockTokenOwner(1, "ST1OWNER");
    contract.mockCommitment(1, Buffer.from("a".repeat(32)));
    const proofHash = Buffer.from("a".repeat(32));
    const signature = Buffer.from("b".repeat(65));
    const result = contract.checkEligibility(1, proofHash, 20, signature);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const history = contract.getVerificationHistory(0).value as VerificationHistory | null;
    expect(history?.tokenId).toBe(1);
    expect(history?.verifier).toBe("ST1OWNER");
    expect(history?.timestamp).toBe(100);
    expect(history?.result).toBe(true);
    const count = contract.getVerificationCount(1).value as number;
    expect(count).toBe(1);
    expect(contract.stxTransfers).toEqual([{ amount: 500, from: "ST1OWNER", to: "ST1ADMIN" }]);
  });

  it("rejects verification for non-owner", () => {
    contract.caller = "ST1ADMIN";
    contract.addEligibilityMetadata(1, "age", 18, 200, "ST1VERIFIER");
    contract.caller = "ST2NONOWNER";
    contract.mockTokenOwner(1, "ST1OWNER");
    contract.mockCommitment(1, Buffer.from("a".repeat(32)));
    const proofHash = Buffer.from("a".repeat(32));
    const signature = Buffer.from("b".repeat(65));
    const result = contract.checkEligibility(1, proofHash, 20, signature);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_OWNER_MISMATCH);
  });

  it("rejects verification for revoked token", () => {
    contract.caller = "ST1ADMIN";
    contract.addEligibilityMetadata(1, "age", 18, 200, "ST1VERIFIER");
    contract.caller = "ST1OWNER";
    contract.mockTokenOwner(1, "ST1OWNER");
    contract.mockCommitment(1, Buffer.from("a".repeat(32)));
    contract.mockRevoked(1);
    const proofHash = Buffer.from("a".repeat(32));
    const signature = Buffer.from("b".repeat(65));
    const result = contract.checkEligibility(1, proofHash, 20, signature);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_TOKEN_REVOKED);
  });

  it("rejects verification when max exceeded", () => {
    contract.caller = "ST1ADMIN";
    contract.addEligibilityMetadata(1, "age", 18, 200, "ST1VERIFIER");
    contract.caller = "ST1OWNER";
    contract.mockTokenOwner(1, "ST1OWNER");
    contract.mockCommitment(1, Buffer.from("a".repeat(32)));
    contract.state.verificationCounts.set(1, 100);
    const proofHash = Buffer.from("a".repeat(32));
    const signature = Buffer.from("b".repeat(65));
    const result = contract.checkEligibility(1, proofHash, 20, signature);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_MAX_VERIFICATIONS_EXCEEDED);
  });

  it("rejects invalid proof hash", () => {
    contract.caller = "ST1ADMIN";
    contract.addEligibilityMetadata(1, "age", 18, 200, "ST1VERIFIER");
    contract.caller = "ST1OWNER";
    contract.mockTokenOwner(1, "ST1OWNER");
    contract.mockCommitment(1, Buffer.from("a".repeat(32)));
    const proofHash = Buffer.from("a".repeat(31));
    const signature = Buffer.from("b".repeat(65));
    const result = contract.checkEligibility(1, proofHash, 20, signature);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_PROOF_HASH);
  });

  it("rejects invalid public signal", () => {
    contract.caller = "ST1ADMIN";
    contract.addEligibilityMetadata(1, "age", 18, 200, "ST1VERIFIER");
    contract.caller = "ST1OWNER";
    contract.mockTokenOwner(1, "ST1OWNER");
    contract.mockCommitment(1, Buffer.from("a".repeat(32)));
    const proofHash = Buffer.from("a".repeat(32));
    const signature = Buffer.from("b".repeat(65));
    const result = contract.checkEligibility(1, proofHash, 0, signature);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_PUBLIC_SIGNAL);
  });

  it("rejects failed commitment verification", () => {
    contract.caller = "ST1ADMIN";
    contract.addEligibilityMetadata(1, "age", 18, 200, "ST1VERIFIER");
    contract.caller = "ST1OWNER";
    contract.mockTokenOwner(1, "ST1OWNER");
    contract.mockCommitment(1, Buffer.from("a".repeat(32)));
    contract.mockVerificationFailure();
    const proofHash = Buffer.from("a".repeat(32));
    const signature = Buffer.from("b".repeat(65));
    const result = contract.checkEligibility(1, proofHash, 20, signature);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_VERIFICATION_FAILED);
  });

  it("rejects public signal below threshold", () => {
    contract.caller = "ST1ADMIN";
    contract.addEligibilityMetadata(1, "age", 18, 200, "ST1VERIFIER");
    contract.caller = "ST1OWNER";
    contract.mockTokenOwner(1, "ST1OWNER");
    contract.mockCommitment(1, Buffer.from("a".repeat(32)));
    const proofHash = Buffer.from("a".repeat(32));
    const signature = Buffer.from("b".repeat(65));
    const result = contract.checkEligibility(1, proofHash, 17, signature);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_PUBLIC_SIGNAL);
  });

  it("disables metadata successfully", () => {
    contract.caller = "ST1ADMIN";
    contract.addEligibilityMetadata(1, "age", 18, 200, "ST1VERIFIER");
    const result = contract.disableMetadata(1);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const metadata = contract.getEligibilityMetadata(1).value as EligibilityMetadata | null;
    expect(metadata?.status).toBe(false);
  });

  it("rejects disabling metadata by non-admin", () => {
    contract.caller = "ST1ADMIN";
    contract.addEligibilityMetadata(1, "age", 18, 200, "ST1VERIFIER");
    contract.caller = "ST2NONADMIN";
    const result = contract.disableMetadata(1);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });

  it("gets verification status correctly", () => {
    contract.caller = "ST1ADMIN";
    contract.addEligibilityMetadata(1, "age", 18, 200, "ST1VERIFIER");
    contract.caller = "ST1OWNER";
    contract.mockTokenOwner(1, "ST1OWNER");
    contract.mockCommitment(1, Buffer.from("a".repeat(32)));
    const proofHash = Buffer.from("a".repeat(32));
    const signature = Buffer.from("b".repeat(65));
    contract.checkEligibility(1, proofHash, 20, signature);
    const result = contract.getVerificationStatus(1);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
  });

  it("sets max verifications successfully", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.setMaxVerificationsPerToken(50);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.maxVerificationsPerToken).toBe(50);
  });

  it("rejects invalid max verifications", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.setMaxVerificationsPerToken(0);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_THRESHOLD);
  });

  it("sets verification fee successfully", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.setVerificationFee(1000);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.verificationFee).toBe(1000);
  });

  it("rejects negative verification fee", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.setVerificationFee(-1);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_THRESHOLD);
  });

  it("sets admin principal successfully", () => {
    contract.caller = "ST1ADMIN";
    const result = contract.setAdminPrincipal("ST2NEWADMIN");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.adminPrincipal).toBe("ST2NEWADMIN");
  });

  it("rejects setting admin by non-admin", () => {
    contract.caller = "ST2NONADMIN";
    const result = contract.setAdminPrincipal("ST3NEW");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });
});