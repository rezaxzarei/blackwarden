import { describe, expect, it } from "vitest";
import {
  DEMO_ML_OUTLIERS,
  DEMO_REMEDIATION_PLANS,
  DEMO_SERVERS,
} from "@/lib/demo-data";

describe("Synthetic Demo Dataset Security & Honesty Invariants", () => {
  it("flags every demo server as synthetic and uses private OOB lab addresses only", () => {
    for (const srv of DEMO_SERVERS) {
      expect(srv.is_synthetic_demo).toBe(true);
      expect(srv.management_address.startsWith("10.200.")).toBe(true);
    }
  });

  it("includes explicit non-compromise disclaimer on every ML outlier report", () => {
    for (const report of DEMO_ML_OUTLIERS) {
      expect(report.advisory_disclaimer).toContain("NOT represent a confirmed compromise");
      expect(report.feature_attributions.length).toBeGreaterThan(0);
    }
  });

  it("keeps generated remediation artifacts credential-free and dry-run safe", () => {
    for (const plan of DEMO_REMEDIATION_PLANS) {
      expect(plan.artifact_content).not.toMatch(/password:\s*["']?[A-Za-z0-9!@#]{6,}["']?\s*$/m);
      expect(plan.rollback_guidance.length).toBeGreaterThan(20);
    }
  });
});
