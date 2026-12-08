import type { ActionPlan } from "@/types/appops";

export type CommandActionViewTone = "execute" | "approval" | "blocked" | "critical";

export interface CommandActionView {
  tone: CommandActionViewTone;
  buttonLabel: string;
  title: string;
  copy: string;
}

export const buildCommandActionView = (
  plan: Pick<ActionPlan, "intent" | "policy" | "risk">,
): CommandActionView => {
  const intent = String(plan.intent);

  if (plan.risk === "critical") {
    return {
      tone: "critical",
      buttonLabel: intent,
      title: "Kritieke actie",
      copy: "Directe uitvoering is geblokkeerd zonder expliciete override. Gebruik eerst audit preview en werk via approval of handmatige operatorflow.",
    };
  }

  if (plan.policy === "blocked") {
    return {
      tone: "blocked",
      buttonLabel: `Geblokkeerd: ${intent}`,
      title: "Policy blokkeert deze actie",
      copy: "AppOps voert deze actie niet uit en vraagt er ook geen approval voor aan. Controleer de policyreden en gebruik alleen een apart ontworpen safe flow.",
    };
  }

  if (plan.policy === "approval_required") {
    return {
      tone: "approval",
      buttonLabel: intent,
      title: "Approval-first handoff",
      copy: "Deze knop maakt een approvalaanvraag en schrijft auditcontext. De externe connectoractie wordt niet uitgevoerd voordat de operatorflow dat toestaat.",
    };
  }

  return {
    tone: "execute",
    buttonLabel: `Uitvoeren: ${intent}`,
    title: "Policy-gated uitvoering",
    copy: "Deze actie gaat door de backend executor, policy en audit. Als er geen veilige executor bestaat, toont AppOps een unsupported/failed handoff in plaats van fake success.",
  };
};
