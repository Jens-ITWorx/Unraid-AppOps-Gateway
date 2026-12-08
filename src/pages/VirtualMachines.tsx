import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CirclePause, CirclePlay, MonitorCog, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";

import { appopsClient } from "@/api/appopsClient";
import { PolicyBadge } from "@/components/PolicyAction";
import { StatusChip } from "@/components/StatusChip";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { UnraidVm, UnraidVmCapability } from "@/types/appops";
import { showError, showSuccess } from "@/utils/toast";
import { formatOperatorError } from "@/lib/operatorError";

const vmStatus = (state: string) => {
  const value = state.toLowerCase();
  if (["running", "started", "online"].includes(value)) return "running" as const;
  if (["stopped", "shutoff", "offline"].includes(value)) return "stopped" as const;
  return "warning" as const;
};

const actionForState = (state: string) => {
  const value = state.toUpperCase();
  if (["SHUTOFF", "STOPPED", "OFFLINE"].includes(value)) return "start";
  if (["PAUSED", "PMSUSPENDED"].includes(value)) return "resume";
  if (["RUNNING", "STARTED", "ONLINE"].includes(value)) return "pause";
  return null;
};

type PendingVmAction = {
  vm: UnraidVm;
  capability: UnraidVmCapability;
};

const VirtualMachines = () => {
  const queryClient = useQueryClient();
  const [pendingAction, setPendingAction] = useState<PendingVmAction | null>(null);
  const query = useQuery({
    queryKey: ["unraid-vms"],
    queryFn: () => appopsClient.getUnraidVms(),
    refetchInterval: 15_000,
  });
  const capabilitiesQuery = useQuery({
    queryKey: ["unraid-vm-capabilities"],
    queryFn: () => appopsClient.getUnraidVmCapabilities(),
    staleTime: 60_000,
  });
  const actionMutation = useMutation({
    mutationFn: ({ vm, capability }: PendingVmAction) => appopsClient.runUnraidVmAction(vm.id, capability.id),
    onSuccess: async (result, variables) => {
      if (result.success) {
        showSuccess(result.message || `${variables.capability.label} uitgevoerd voor ${variables.vm.name}.`);
      } else if (result.decision === "approval_required" || result.result === "approval_required") {
        showSuccess(`Approval aangemaakt voor ${variables.capability.label.toLowerCase()} op ${variables.vm.name}.`);
      } else {
        showError(result.message || `${variables.capability.label} kon niet worden uitgevoerd.`);
      }
      setPendingAction(null);
      await queryClient.invalidateQueries({ queryKey: ["unraid-vms"] });
      await queryClient.invalidateQueries({ queryKey: ["approvals"] });
    },
    onError: (error) => {
      showError(formatOperatorError(error, "VM-actie mislukt."));
    },
  });
  const vms = query.data?.vms || [];
  const capabilities = capabilitiesQuery.data?.actions || [];
  const running = vms.filter(vm => vmStatus(vm.state) === "running").length;
  const inventoryError = query.isError
    ? formatOperatorError(query.error, "VM-inventaris laden mislukt.")
    : query.data?.status && query.data.status !== "ok"
      ? formatOperatorError(query.data.reason, "VM-inventaris laden mislukt.")
      : null;

  const openAction = (vm: UnraidVm) => {
    const action = actionForState(vm.state);
    const capability = capabilities.find(item => item.id === action);
    if (!capability || !capability.executionSupported) {
      showError("Voor deze VM-status is geen veilige actie beschikbaar.");
      return;
    }
    setPendingAction({ vm, capability });
  };

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Unraid compute control</p>
          <h2>Virtual Machines</h2>
          <p className="mt-1 text-sm text-slate-400">Live inventaris en gecontroleerde VM-acties via Unraid GraphQL.</p>
        </div>
        <Button type="button" variant="outline" onClick={() => query.refetch()} disabled={query.isFetching} className="border-slate-800 bg-slate-900">
          <RefreshCw className={`mr-2 h-4 w-4 ${query.isFetching ? "animate-spin" : ""}`} />
          Vernieuwen
        </Button>
      </div>

      <div className="grid overflow-hidden rounded-md border border-slate-800 bg-slate-900 sm:grid-cols-3">
        <div className="border-b border-slate-800 p-5 sm:border-b-0 sm:border-r">
            <p className="text-[10px] font-bold uppercase text-slate-500">Totaal</p>
            <p className="mt-2 font-mono text-2xl font-semibold text-white">{inventoryError ? "n/a" : vms.length}</p>
        </div>
        <div className="border-b border-slate-800 p-5 sm:border-b-0 sm:border-r">
            <p className="text-[10px] font-bold uppercase text-slate-500">Actief</p>
            <p className="mt-2 font-mono text-2xl font-semibold text-emerald-400">{inventoryError ? "n/a" : running}</p>
        </div>
        <div className="p-5">
            <p className="text-[10px] font-bold uppercase text-slate-500">Besturing</p>
            <p className="mt-2 text-sm font-bold text-white">{capabilitiesQuery.isSuccess ? "Policy-aware" : capabilitiesQuery.isError ? "Niet beschikbaar" : "Controleren..."}</p>
            <p className="mt-1 text-[10px] text-slate-500">Unraid GraphQL + audit/jobs</p>
        </div>
      </div>

      {inventoryError ? (
        <div className="signal-rail rounded-md border border-amber-500/30 bg-amber-500/5 p-4 pl-5 text-sm text-amber-100">
          <p className="font-bold">VM Manager-status kon niet via de API worden vastgesteld.</p>
          <p className="mt-1 text-amber-100/75">{inventoryError}</p>
          <p className="mt-2 text-xs text-amber-200/60">Dit betekent niet dat VM Manager uitgeschakeld is. Geef de AppOps-sleutel minimaal vm:read; besturing vereist vm:update of vm:*.</p>
          <Button type="button" variant="outline" size="sm" className="mt-3 border-amber-500/30" onClick={() => void query.refetch()}>
            <RefreshCw className="h-4 w-4" /> Opnieuw laden
          </Button>
        </div>
      ) : null}

      <Card className="border-slate-800 bg-slate-900/50">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm font-bold uppercase text-slate-400">
            <MonitorCog className="h-4 w-4 text-blue-400" />
            Live VM inventory
          </CardTitle>
        </CardHeader>
        <CardContent className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {vms.map(vm => {
            const action = actionForState(vm.state);
            const capability = capabilities.find(item => item.id === action);
            const ActionIcon = action === "pause" ? CirclePause : CirclePlay;
            return (
              <div key={vm.id || vm.name} className="flex min-h-40 flex-col rounded-lg border border-slate-800 bg-slate-950 p-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="truncate text-sm font-bold text-white">{vm.name}</p>
                    <p className="mt-1 truncate font-mono text-[10px] text-slate-500">{vm.id}</p>
                  </div>
                  <StatusChip status={vmStatus(vm.state)} />
                </div>
                <p className="mt-4 text-xs uppercase text-slate-400">{vm.state}</p>
                <div className="mt-auto flex items-center justify-between gap-3 pt-5">
                  {capability ? <PolicyBadge decision={capability.policyDecision} /> : <span className="text-[10px] text-slate-600">Geen veilige transitie</span>}
                  {capability ? (
                    <Button
                      type="button"
                      size="sm"
                      variant={capability.policyDecision === "approval_required" ? "outline" : "default"}
                      disabled={actionMutation.isPending || !capability.executionSupported}
                      onClick={() => openAction(vm)}
                      className={capability.policyDecision === "approval_required" ? "border-amber-500/30 bg-amber-500/10 text-amber-200 hover:bg-amber-500/20" : "bg-blue-600 hover:bg-blue-500"}
                    >
                      <ActionIcon className="mr-2 h-4 w-4" />
                      {capability.policyDecision === "approval_required" ? "Approval" : capability.label}
                    </Button>
                  ) : null}
                </div>
              </div>
            );
          })}
          {!query.isPending && !inventoryError && vms.length === 0 ? (
            <div className="rounded-lg border border-slate-800 bg-slate-950 p-8 text-center text-sm text-slate-500 md:col-span-2 xl:col-span-3">
              Geen VM&apos;s gerapporteerd door de huidige Unraid API.
            </div>
          ) : null}
          {inventoryError ? (
            <div className="app-empty-state md:col-span-2 xl:col-span-3">
              VM-inventaris is niet als geldige live dataset beschikbaar.
            </div>
          ) : null}
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="flex items-start gap-3 rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-4">
          <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" />
          <p className="text-xs leading-5 text-emerald-100/75">Start en resume vereisen bevestiging en schrijven een job, live post-check en audit-event. Pause loopt via Approvals.</p>
        </div>
        <div className="flex items-start gap-3 rounded-lg border border-rose-500/20 bg-rose-500/5 p-4">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" />
          <p className="text-xs leading-5 text-rose-100/75">Stop, reboot, reset en force-stop blijven geblokkeerd. De huidige Unraid stop-mutatie kan na timeout zelf forceren.</p>
        </div>
      </div>

      <AlertDialog open={Boolean(pendingAction)} onOpenChange={open => !open && setPendingAction(null)}>
        <AlertDialogContent className="border-slate-800 bg-slate-950 text-slate-100">
          <AlertDialogHeader>
            <AlertDialogTitle>{pendingAction?.capability.label}: {pendingAction?.vm.name}</AlertDialogTitle>
            <AlertDialogDescription className="leading-6 text-slate-400">
              {pendingAction?.capability.policyDecision === "approval_required"
                ? "Deze actie onderbreekt de VM-workload. Er wordt eerst een approval aangemaakt; pas na goedkeuring kan AppOps uitvoeren."
                : "AppOps controleert de huidige VM-status, voert de Unraid-mutatie uit en verifieert daarna de nieuwe status. De volledige keten wordt geaudit."}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div className="rounded-lg border border-slate-800 bg-slate-900 p-3 text-xs text-slate-300">
            <p><span className="text-slate-500">Huidige status:</span> {pendingAction?.vm.state}</p>
            <p className="mt-1"><span className="text-slate-500">Policy:</span> {pendingAction?.capability.policyDecision}</p>
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel className="border-slate-700 bg-slate-900 text-slate-200 hover:bg-slate-800">Annuleren</AlertDialogCancel>
            <AlertDialogAction
              disabled={!pendingAction || actionMutation.isPending}
              onClick={() => pendingAction && actionMutation.mutate(pendingAction)}
              className={pendingAction?.capability.policyDecision === "approval_required" ? "bg-amber-600 hover:bg-amber-500" : "bg-blue-600 hover:bg-blue-500"}
            >
              {actionMutation.isPending ? "Bezig..." : pendingAction?.capability.policyDecision === "approval_required" ? "Approval aanvragen" : "Bevestigen"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
};

export default VirtualMachines;
