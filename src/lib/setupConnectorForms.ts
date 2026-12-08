import type { ConnectorSettings } from "@/types/appops";

export type OptionalConnectorForm = {
  url: string;
  identity: string;
  apiKey: string;
  verifyTls: boolean;
  outpostUrl: string;
  expectEmbeddedOutpost: boolean;
};

export const emptyOptionalConnectorForm: OptionalConnectorForm = {
  url: "",
  identity: "",
  apiKey: "",
  verifyTls: false,
  outpostUrl: "",
  expectEmbeddedOutpost: false,
};

export const optionalConnectorFormFromSettings = (settings?: ConnectorSettings): OptionalConnectorForm => ({
  url: settings?.safeConfig.url || "",
  identity: settings?.safeConfig.identity || "",
  apiKey: "",
  verifyTls: Boolean(settings?.safeConfig.verifyTls),
  outpostUrl: settings?.safeConfig.outpostUrl || "",
  expectEmbeddedOutpost: Boolean(settings?.safeConfig.expectEmbeddedOutpost),
});

export const mergeSafeConfigIntoOptionalForm = (
  current: OptionalConnectorForm,
  settings?: ConnectorSettings,
): OptionalConnectorForm => ({
  ...optionalConnectorFormFromSettings(settings),
  apiKey: current.apiKey,
});

export const buildOptionalConnectorEditForm = (
  current: OptionalConnectorForm | undefined,
  settings?: ConnectorSettings,
): OptionalConnectorForm => ({
  ...mergeSafeConfigIntoOptionalForm(current || emptyOptionalConnectorForm, settings),
  apiKey: current?.apiKey || "",
});
