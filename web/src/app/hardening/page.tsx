"use client";

import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, ShieldCheck, XCircle } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { SeverityBadge } from "@/components/ui/badge";
import { CodeViewer } from "@/components/ui/code-viewer";
import { createBlackwardenClient } from "@/lib/api-client";

export default function HardeningAndCompliancePage() {
  const { demoMode } = useAppPreferences();
  const client = createBlackwardenClient(demoMode);
  const [selectedPlanIdx, setSelectedPlanIdx] = useState(0);

  const { data: compliance = [] } = useQuery({
    queryKey: ["compliance", demoMode],
    queryFn: () => client.listCompliance(),
  });
  const { data: plans = [] } = useQuery({
    queryKey: ["remediation-plans", demoMode],
    queryFn: () => client.listRemediationPlans(),
  });

  const activePlan = plans[selectedPlanIdx] ?? plans[0];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Hardening &amp; Compliance Center</h1>
        <p className="mt-1 text-sm text-muted">
          NIST SP 800-53, CIS Controls v8, and DISA STIG coverage paired with dry-run-ready
          Remediation-as-Code artifacts.
        </p>
      </div>

      {/* Compliance Framework Summary Cards */}
      <div className="grid gap-4 md:grid-cols-3">
        {compliance.map((fw) => (
          <Card key={fw.framework_id}>
            <CardBody className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-semibold text-sky-500">
                  {fw.framework_id}
                </span>
                <span className="font-mono text-lg font-bold">{fw.compliance_percent}%</span>
              </div>
              <div className="text-xs font-medium text-foreground">{fw.framework_name}</div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-border">
                <div
                  className="h-full rounded-full bg-sky-500"
                  style={{ width: `${fw.compliance_percent}%` }}
                />
              </div>
              <div className="flex justify-between text-[11px] text-muted">
                <span>{fw.passed_controls} passed</span>
                <span className="text-red-500">{fw.failed_controls} failing</span>
              </div>
              <div className="space-y-1.5 border-t border-border pt-2.5 text-xs">
                {fw.controls.slice(0, 4).map((ctrl) => (
                  <div key={ctrl.control_id} className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-[11px]">{ctrl.control_id}</span>
                    {ctrl.passed ? (
                      <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
                    ) : (
                      <XCircle className="h-3.5 w-3.5 shrink-0 text-red-500" />
                    )}
                  </div>
                ))}
              </div>
            </CardBody>
          </Card>
        ))}
      </div>

      {/* Remediation-as-Code Exporter */}
      <Card>
        <CardHeader
          title="Remediation-as-Code Plans (Read-Only / GitOps Safe)"
          subtitle="Exportable Ansible playbooks, vendor CLI dry-run scripts, and Redfish PATCH diffs — never auto-reboots or auto-flashes"
          action={<ShieldCheck className="h-4 w-4 text-emerald-500" />}
        />
        <CardBody className="space-y-5">
          <div className="flex flex-wrap gap-2">
            {plans.map((plan, idx) => (
              <button
                key={plan.plan_id}
                type="button"
                onClick={() => setSelectedPlanIdx(idx)}
                className={`rounded-lg border px-3 py-2 text-left text-xs transition-colors ${
                  idx === selectedPlanIdx
                    ? "border-sky-500 bg-sky-500/10 text-foreground"
                    : "border-border bg-surface-elevated/40 text-muted hover:text-foreground"
                }`}
              >
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={plan.priority} />
                  <span className="font-mono font-semibold">{plan.management_address}</span>
                </div>
                <div className="mt-1 text-[11px]">{plan.artifact_format.replaceAll("_", " ")}</div>
              </button>
            ))}
          </div>

          {activePlan && (
            <div className="space-y-4">
              <div className="grid gap-4 lg:grid-cols-2">
                <div className="rounded-lg border border-border bg-surface-elevated/40 p-4 text-xs">
                  <div className="font-semibold text-foreground">Expected Security Impact</div>
                  <p className="mt-1.5 leading-relaxed text-muted">
                    {activePlan.expected_security_impact}
                  </p>
                </div>
                <div className="rounded-lg border border-border bg-surface-elevated/40 p-4 text-xs">
                  <div className="font-semibold text-foreground">Rollback Guidance</div>
                  <pre className="mt-1.5 whitespace-pre-wrap font-mono text-[11px] text-muted">
                    {activePlan.rollback_guidance}
                  </pre>
                </div>
              </div>

              <CodeViewer
                title={`${activePlan.title} [${activePlan.artifact_format}]`}
                filename={`remediate_${activePlan.management_address}_${activePlan.artifact_format}.${
                  activePlan.artifact_format === "ansible_playbook"
                    ? "yml"
                    : activePlan.artifact_format === "redfish_patch_diff"
                      ? "json"
                      : "sh"
                }`}
                content={activePlan.artifact_content}
              />
            </div>
          )}
        </CardBody>
      </Card>
    </div>
  );
}
