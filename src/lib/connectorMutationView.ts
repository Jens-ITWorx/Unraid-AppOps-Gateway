export type ConnectorMutationOperation = "bind" | "unbind";
export type ConnectorMutationTone = "success" | "error";

export interface ConnectorMutationFeedbackInput {
  operation: ConnectorMutationOperation;
  connectorId: string;
  subjectName: string;
  success: boolean;
  message?: string;
}

export interface ConnectorMutationFeedback {
  tone: ConnectorMutationTone;
  title: string;
  description: string;
}

export const buildConnectorMutationKey = (
  operation: ConnectorMutationOperation,
  connectorId: string,
  subjectId: string,
): string => `${operation}:${connectorId}:${subjectId}`;

export const buildConnectorMutationFeedback = (input: ConnectorMutationFeedbackInput): ConnectorMutationFeedback => {
  if (!input.success) {
    return {
      tone: "error",
      title: `${input.subjectName} niet opgeslagen`,
      description: input.message || "Connectorbinding kon niet worden bijgewerkt. Controleer setup en probeer opnieuw.",
    };
  }

  if (input.operation === "bind") {
    return {
      tone: "success",
      title: `${input.subjectName} binding opgeslagen`,
      description: `Metadata-only koppeling aan ${input.connectorId}; er is geen container gemuteerd.`,
    };
  }

  return {
    tone: "success",
    title: `${input.subjectName} binding verwijderd`,
    description: `Metadata-only ontkoppeld van ${input.connectorId}; app en container blijven bestaan.`,
  };
};
