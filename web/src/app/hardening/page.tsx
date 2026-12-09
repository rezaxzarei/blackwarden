"use client";

import React, { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, ShieldCheck, XCircle } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { SeverityBadge } from "@/components/ui/badge";
import { CodeViewer } from "@/components/ui/code-viewer";
import { createBlackwardenClient } from "@/lib/api-client";

export default function HardeningAndCompliancePage() {
  const { apiBaseUrl, accessToken, isAuthenticated } = useAppPreferences();
  const client = useMemo(
    () => createBlackwardenClient({ baseUrl: apiBaseUrl, accessToken: accessToken ?? undefined }),
    [apiBaseUrl, accessToken]
  );
  const [selectedPlanIdx, setSelectedPlanIdx] = useState(0);

  const { data: compliance = [] } = useQuery({
    queryKey: ["compliance", apiBaseUrl, accessToken],
    queryFn: () => client.listCompliance(),
    enabled: isAuthenticated,
  });
  const { data: plans = [] } = useQuery({
    queryKey: ["remediation-plans", apiBaseUrl, accessToken],
    queryFn: () => client.listRemediationPlans(),
    enabled: isAuthenticated,
  });

  const activePlan = plans[selectedPlanIdx] ?? plans[0];

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-accent">
          COMPLIANCE BENCHMARKS &amp; REMEDIATION-AS-CODE
        </div>
        <h1 className="mt-1 text-xl font-bold tracking-[-0.025em]">
          Hardening &amp; Compliance Workbench
        </h1>
      </div>

      {/* Compliance Framework Cards */}
      {compliance.length > 0 ? (
        <div className="grid gap-4 md:grid-cols-3">
          {compliance.map((fw) => (
            <Card key={fw.framework_id}>
              <CardBody className="space-y-3">
                <div className="flex items-baseline justify-between">
                  <span className="font-mono text-[11px] font-bold tracking-[0.08em] text-accent">
                    {fw.framework_id}
                  </span>
                  <span className="font-mono text-xl font-bold tabular-nums">
                    {fw.compliance_percent}%
                  </span>
                </div>
                <div className="text-xs font-medium text-foreground">{fw.framework_name}</div>
                <div className="h-1.5 w-full overflow-hidden rounded-[2px] bg-border">
                  <div
                    className="h-full bg-accent transition-all duration-200"
                    style={{ width: `${fw.compliance_percent}%` }}
                  />
                </div>
                <div className="flex justify-between font-mono text-[10px] text-muted tabular-nums">
                  <span className="text-led-ok">{fw.passed_controls} PASSED</span>
                  <span className="text-led-critical">{fw.failed_controls} FAILING</span>
                </div>
                <div className="space-y-1.5 border-t border-border pt-2.5 text-xs">
                  {fw.controls.slice(0, 4).map((ctrl) => (
                    <div key={ctrl.control_id} className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-[11px] text-foreground/90">
                        {ctrl.control_id}
                      </span>
                      {ctrl.passed ? (
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-led-ok" />
                      ) : (
                        <XCircle className="h-3.5 w-3.5 shrink-0 text-led-critical" />
                      )}
                    </div>
                  ))}
                </div>
              </CardBody>
            </Card>
          ))}
        </div>
      ) : (
        <Card>
          <CardBody className="py-8 text-center font-mono text-xs text-muted">
            Compliance posture across CIS, NIST SP 800-193, and ISO 27001 will populate once
            management controller assessments are ingested.
          </CardBody>
        </Card>
      )}

      {/* Remediation-as-Code Workbench */}
      <Card>
        <CardHeader
          eyebrow="GITOPS SAFE · DRY-RUN BY DEFAULT · ZERO AUTO-REBOOT"
          title="Remediation-as-Code Artifacts"
          subtitle="Exportable Ansible playbooks, vendor CLI scripts (ilorest / racadm / sum), and Redfish PATCH previews"
          action={<ShieldCheck className="h-4 w-4 text-led-ok" />}
        />
        <CardBody className="space-y-4">
          {plans.length === 0 ? (
            <div className="py-8 text-center font-mono text-xs text-muted">
              No Remediation-as-Code plans generated yet. Generate plans via the Control Plane API
              after ingesting findings for your fleet.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap gap-2">
                {plans.map((plan, idx) => (
                  <button
                    key={plan.plan_id}
                    type="button"
                    onClick={() => setSelectedPlanIdx(idx)}
                    className={`rounded-[4px] border px-3 py-2 text-left transition-colors ${
                      idx === selectedPlanIdx
                        ? "border-accent bg-accent/10 text-foreground"
                        : "border-border bg-surface-elevated/40 text-muted hover:border-border-strong hover:text-foreground"
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={plan.priority} />
                      <span className="font-mono text-xs font-semibold tabular-nums">
                        {plan.management_address}
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[10px] uppercase tracking-[0.06em]">
                      {plan.artifact_format.replaceAll("_", " ")}
                    </div>
                  </button>
                ))}
              </div>

              {activePlan && (
                <div className="space-y-4">
                  <div className="grid gap-4 lg:grid-cols-2">
                    <div className="rounded-chassis border border-border bg-surface-elevated/40 p-3.5 text-xs">
                      <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-accent">
                        Expected Security Impact
                      </div>
                      <p className="mt-1.5 leading-relaxed text-foreground/90">
                        {activePlan.expected_security_impact}
                      </p>
                    </div>
                    <div className="rounded-chassis border border-border bg-surface-elevated/40 p-3.5 text-xs">
                      <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-led-ok">
                        Rollback Runbook
                      </div>
                      <pre className="mt-1.5 whitespace-pre-wrap font-mono text-[11px] leading-relaxed text-muted">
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
            </>
          )}
        </CardBody>
      </Card>
    </div>
  );
}
