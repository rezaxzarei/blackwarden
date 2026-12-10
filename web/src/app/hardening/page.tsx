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
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">
          Policies &amp; Hardening
        </h1>
        <p className="text-sm text-muted-foreground">
          Compliance benchmarks and GitOps-safe Remediation-as-Code artifacts across all 20
          enterprise hardware vendors.
        </p>
      </div>

      {/* Compliance Framework Cards */}
      {compliance.length > 0 ? (
        <div className="grid gap-4 md:grid-cols-3">
          {compliance.map((fw) => (
            <Card key={fw.framework_id}>
              <CardBody className="space-y-4">
                <div className="flex items-baseline justify-between">
                  <span className="font-mono text-xs font-semibold tracking-wider text-primary">
                    {fw.framework_id}
                  </span>
                  <span className="font-mono text-2xl font-semibold tabular-nums text-foreground">
                    {fw.compliance_percent}%
                  </span>
                </div>
                <div className="text-sm font-medium text-foreground">{fw.framework_name}</div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                  <div
                    className="h-full rounded-full bg-primary transition-all duration-300"
                    style={{ width: `${fw.compliance_percent}%` }}
                  />
                </div>
                <div className="flex justify-between font-mono text-xs tabular-nums">
                  <span className="text-chart-4">{fw.passed_controls} passed</span>
                  <span className="text-destructive">{fw.failed_controls} failing</span>
                </div>
                <div className="space-y-2 border-t border-border/50 pt-3 text-xs">
                  {fw.controls.slice(0, 4).map((ctrl) => (
                    <div key={ctrl.control_id} className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-foreground/90">
                        {ctrl.control_id}
                      </span>
                      {ctrl.passed ? (
                        <CheckCircle2 className="h-4 w-4 shrink-0 text-chart-4" />
                      ) : (
                        <XCircle className="h-4 w-4 shrink-0 text-destructive" />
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
          <CardBody className="py-10 text-center text-sm text-muted-foreground">
            Compliance posture across CIS, NIST SP 800-193, and ISO 27001 will populate once
            hardware assessments are ingested.
          </CardBody>
        </Card>
      )}

      {/* Remediation-as-Code Workbench */}
      <Card>
        <CardHeader
          title="Remediation-as-Code artifacts"
          subtitle="Exportable Ansible playbooks, vendor CLI scripts (ilorest / racadm / EOS / PAN-OS / ONTAP), and Redfish PATCH previews"
          action={<ShieldCheck className="h-4 w-4 text-chart-4" />}
        />
        <CardBody className="space-y-5">
          {plans.length === 0 ? (
            <div className="py-10 text-center text-sm text-muted-foreground">
              No Remediation-as-Code plans generated yet. Plans are created automatically when
              findings are evaluated for your managed infrastructure.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap gap-2.5">
                {plans.map((plan, idx) => (
                  <button
                    key={plan.plan_id}
                    type="button"
                    onClick={() => setSelectedPlanIdx(idx)}
                    className={`rounded-xl border px-4 py-2.5 text-left transition-colors ${
                      idx === selectedPlanIdx
                        ? "border-primary bg-primary/10 text-foreground shadow-xs"
                        : "border-border/60 bg-background/60 text-muted-foreground hover:border-border-strong hover:text-foreground"
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={plan.priority} />
                      <span className="font-mono text-xs font-semibold tabular-nums">
                        {plan.management_address}
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[11px] uppercase tracking-wide text-muted-foreground">
                      {plan.artifact_format.replaceAll("_", " ")}
                    </div>
                  </button>
                ))}
              </div>

              {activePlan && (
                <div className="space-y-4">
                  <div className="grid gap-4 lg:grid-cols-2">
                    <div className="rounded-2xl border border-border/60 bg-muted/35 p-4 text-xs">
                      <div className="text-xs font-semibold text-primary">
                        Expected security impact
                      </div>
                      <p className="mt-1.5 leading-relaxed text-foreground/90">
                        {activePlan.expected_security_impact}
                      </p>
                    </div>
                    <div className="rounded-2xl border border-border/60 bg-muted/35 p-4 text-xs">
                      <div className="text-xs font-semibold text-chart-4">Rollback runbook</div>
                      <pre className="mt-1.5 whitespace-pre-wrap font-mono text-[11px] leading-relaxed text-muted-foreground">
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

      <div className="rounded-xl border border-border/50 bg-muted/45 px-4 py-3 text-sm text-muted-foreground backdrop-blur-lg">
        Read-only safety invariant: Blackwarden generates dry-run artifacts for operator review and
        never auto-reboots servers, flashes firmware, or mutates production hardware directly.
      </div>
    </div>
  );
}
