export interface AiChatSuggestedActionNotice {
  title: string;
  description: string;
  items: string[];
  executionCopyAllowed: boolean;
}

export const getAiChatSuggestedActionNotice = (actions: string[] = []): AiChatSuggestedActionNotice => ({
  title: "Advisory suggestions",
  description: "Deze chat start geen jobs, approvals of acties. Gebruik de expliciete AppOps flows voor uitvoering.",
  items: actions,
  executionCopyAllowed: false,
});
