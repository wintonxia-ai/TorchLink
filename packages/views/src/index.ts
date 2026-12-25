/// <reference path="./env.d.ts" />
export { MailApp, buildBlockedHtmlSrcDoc, type MailAppProps } from './views/MailApp';
export { CalendarApp, type CalendarAppProps } from './views/CalendarApp';
export { ContactsApp, type ContactsAppProps } from './views/ContactsApp';
export { BotIdentityApp, type BotIdentityAppProps } from './views/BotIdentityApp';
export { ComposeDialog, type ComposeDialogProps } from './components/ComposeDialog';
export { SyncHealthPopover, type SyncHealthPopoverProps } from './components/SyncHealthPopover';
export {
  ControlPlaneOfflineBar,
  type ControlPlaneOfflineBarProps,
} from './components/ControlPlaneOfflineBar';
export {
  MailTemplateStudioDialog,
  type MailTemplateStudioDialogProps,
} from './components/MailTemplateStudioDialog';
export {
  BusinessCardStudioDialog,
  type BusinessCardStudioDialogProps,
} from './components/BusinessCardStudioDialog';
export {
  formatHumanDisplayName,
  isTechnicalUserId,
  MAX_HUMAN_DISPLAY_NAME_LENGTH,
  sanitizeSenderDisplayName,
} from './utils/display-name';
