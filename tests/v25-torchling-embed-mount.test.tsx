import fs from 'node:fs';
import path from 'node:path';
import postcss from 'postcss';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import {
  compileVisualMailTemplateToHtml,
  createVisualPresetById,
} from '@torchlink/core-sdk';
import {
  BotCommunicationPassportCard,
  createTorchlinkCalendarLayer,
  TorchlingMount,
} from '@torchlink/torchling-mount';
import { StandaloneShellApp } from '../apps/standalone-shell/src/App';
import { UI_APPEARANCE_STORAGE_KEY } from '../apps/standalone-shell/src/theme';

describe('TorchLink V2.5：方案 A 双主题 + 预构建嵌入包作用域隔离 + 通信护照卡 + 外部日历图层', () => {
  afterEach(() => {
    window.localStorage.removeItem(UI_APPEARANCE_STORAGE_KEY);
    document.documentElement.dataset.torchlingTheme = 'v3';
    document.documentElement.dataset.theme = 'light';
    document.documentElement.style.colorScheme = 'light';
    document.documentElement.style.backgroundColor = '';
  });

  it('方案 A 双主题色板（#0f1115 / #faf9f7 / #f59e0b / #b45309）生效、旧翡翠暗绿彻底退场、且嵌入样式源与产物严禁包含 :root', async () => {
    const standaloneThemeCss = fs.readFileSync(
      path.resolve(process.cwd(), 'apps/standalone-shell/src/styles/standalone-theme.css'),
      'utf8',
    );
    const embedThemeCss = fs.readFileSync(
      path.resolve(process.cwd(), 'packages/views/src/styles/torchlink-theme.css'),
      'utf8',
    );
    const standaloneHtml = fs.readFileSync(
      path.resolve(process.cwd(), 'apps/standalone-shell/index.html'),
      'utf8',
    );

    // Scheme A colors present in standalone & scoped embed theme
    for (const css of [standaloneThemeCss, embedThemeCss]) {
      expect(css).toContain('#0f1115');
      expect(css).toContain('#14171c');
      expect(css).toContain('#1b1f27');
      expect(css).toContain('#faf9f7');
      expect(css).toContain('#f2f0ec');
      expect(css).toContain('#f59e0b');
      expect(css).toContain('#b45309');
      expect(css).toContain('#92400e');
      // Legacy emerald / old gold eliminated
      expect(css).not.toContain('#092c29');
      expect(css).not.toContain('#031b1b');
      expect(css).not.toContain('#ffc84d');
    }

    // Standalone index.html anti-flash script uses Scheme A colors
    expect(standaloneHtml).toContain('#faf9f7');
    expect(standaloneHtml).toContain('#0f1115');

    // HARD REDLINE: packages/views/src/styles/torchlink-theme.css has ZERO :root or global wildcard rules!
    expect(embedThemeCss).not.toMatch(/:root\b/);
    expect(embedThemeCss).not.toMatch(/\[data-torchling-theme=['"]v3['"]\]\s*\*/);
    expect(embedThemeCss).not.toMatch(/html\[data-torchling-theme/);
    expect(embedThemeCss).toContain('.torchlink-mount-root');

    // Prebuilt packages/torchling-mount/dist/style.css MUST strictly scope EVERY rule (outside @keyframes/@media)
    // to .torchlink-mount-root (zero global .container, zero :root, zero bare html/body)
    const builtCssPath = path.resolve(process.cwd(), 'packages/torchling-mount/dist/style.css');
    expect(fs.existsSync(builtCssPath)).toBe(true);
    const builtStyleCss = fs.readFileSync(builtCssPath, 'utf8');
    expect(builtStyleCss).not.toMatch(/:root\b/);
    expect(builtStyleCss).not.toMatch(/\[data-torchling-theme=['"]v3['"]\]\s*\*/);
    expect(builtStyleCss).not.toMatch(/(^|[},;\s])\.container\b/);
    expect(builtStyleCss).toContain('.torchlink-mount-root');

    const parsedCss = postcss.parse(builtStyleCss);
    const unscopedSelectors: string[] = [];
    parsedCss.walkRules((rule) => {
      if (rule.parent && rule.parent.type === 'atrule' && /keyframes$/i.test(rule.parent.name)) {
        return;
      }
      for (const selector of rule.selectors) {
        if (!selector.includes('.torchlink-mount-root')) {
          unscopedSelectors.push(selector);
        }
      }
    });
    expect(unscopedSelectors).toEqual([]);

    // P1-3: Prebuilt dist/index.d.ts MUST NOT contain a broken ./styles.css reference
    const builtDtsPath = path.resolve(process.cwd(), 'packages/torchling-mount/dist/index.d.ts');
    expect(fs.existsSync(builtDtsPath)).toBe(true);
    const builtDts = fs.readFileSync(builtDtsPath, 'utf8');
    expect(builtDts).not.toContain('./styles.css');

    // Standalone shell toggle switches light <-> dark cleanly with Scheme A backgroundColor,
    // AND ComposeDialog + MailTemplateStudioDialog strictly inherit data-theme="dark" & data-host-tokens="inherited" (P1-2 + P2-5)
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="mail" />);
    const toggleBtn = await screen.findByTestId('theme-toggle-btn');
    expect(document.documentElement.dataset.theme).toBe('light');

    await user.click(toggleBtn);
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(document.documentElement.style.backgroundColor).toMatch(/rgb\(15,\s*17,\s*21\)|#0f1115/i);

    // Open ComposeDialog in standalone dark mode -> must carry data-theme="dark", data-host-tokens="inherited",
    // full-viewport flexbox centering stage, and ZERO -translate-x-1/2 / -translate-y-1/2 classes
    await user.click(await screen.findByRole('button', { name: '写邮件' }));
    const composeDialog = await screen.findByRole('dialog');
    const composeRoot = composeDialog.closest('.torchlink-mount-root');
    expect(composeRoot).toHaveAttribute('data-theme', 'dark');
    expect(composeRoot).toHaveAttribute('data-host-tokens', 'inherited');
    expect(composeDialog.className).not.toContain('-translate-x-1/2');
    expect(composeDialog.className).not.toContain('-translate-y-1/2');
    const composeStage = composeDialog.closest('[data-testid="torchlink-dialog-stage"]') as HTMLElement;
    expect(composeStage).toBeTruthy();
    expect(composeStage.style.display).toBe('flex');
    expect(composeStage.style.alignItems).toBe('center');
    expect(composeStage.style.justifyContent).toBe('center');
    expect(composeStage.style.position).toBe('fixed');
    expect(composeStage.style.zIndex).toBe('110');
    await user.click(within(composeDialog).getByRole('button', { name: '关闭写信窗口' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

    // Open MailTemplateStudioDialog in standalone dark mode -> must carry data-theme="dark", data-host-tokens="inherited",
    // full-viewport flexbox centering stage, and ZERO -translate-x-1/2 / -translate-y-1/2 classes
    await user.click(screen.getByRole('button', { name: '邮件模板' }));
    const tplDialog = await screen.findByRole('dialog');
    const tplRoot = tplDialog.closest('.torchlink-mount-root');
    expect(tplRoot).toHaveAttribute('data-theme', 'dark');
    expect(tplRoot).toHaveAttribute('data-host-tokens', 'inherited');
    expect(tplDialog.className).not.toContain('-translate-x-1/2');
    expect(tplDialog.className).not.toContain('-translate-y-1/2');
    const tplStage = tplDialog.closest('[data-testid="torchlink-dialog-stage"]') as HTMLElement;
    expect(tplStage).toBeTruthy();
    expect(tplStage.style.display).toBe('flex');
    expect(tplStage.style.alignItems).toBe('center');
    expect(tplStage.style.justifyContent).toBe('center');
    await user.click(within(tplDialog).getByRole('button', { name: '关闭邮件模板管理' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('TorchlingMount 在 hostMode="torchling-embedded" 下隐藏独立建/审/停 Bot 表单、回跳组织管理、不覆写宿主 DOM 且受控 theme 透传至 ComposeDialog', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    const onNavigateToHostOrgBot = vi.fn();

    document.documentElement.dataset.theme = 'dark';

    const { container, rerender } = render(
      <TorchlingMount
        adapter={adapter}
        hostMode="torchling-embedded"
        activeApp="mail"
        onNavigateToHostOrgBot={onNavigateToHostOrgBot}
      />,
    );

    // Mail workspace loads cleanly with embedded compact bar (no second 68px rail, no outer hard border)
    await screen.findByRole('heading', { name: /两台 500 kW 储能变流器报价修订/ });
    const mountRoot = container.querySelector('.torchlink-mount-root') as HTMLElement;
    expect(mountRoot).toBeTruthy();
    expect(mountRoot).toHaveAttribute('data-theme', 'dark');
    expect(mountRoot).toHaveAttribute('data-host-mode', 'torchling-embedded');
    expect(mountRoot.className).not.toContain('border-[var(--border)]');
    // Host documentElement was NOT mutated
    expect(document.documentElement.dataset.theme).toBe('dark');

    // V2.7: Embedded workspace bar uses native WeCom-mail wording (邮件 / 联系人 / 邮件模板 + subtle 企业名片与记录)
    // and NEVER renders forbidden external/subsystem/ledger strings!
    const FORBIDDEN_EMBEDDED_WORDS = [
      '载入炬联工作区',
      '正在连接炬联',
      '炬联工作区',
      '对外核验与交接台账',
      '（只读）',
      '台账',
    ];
    const bar = screen.getByTestId('torchling-embedded-workspace-bar');
    expect(within(bar).getByRole('tab', { name: '邮件' })).toBeInTheDocument();
    expect(within(bar).getByRole('tab', { name: '联系人' })).toBeInTheDocument();
    expect(within(bar).getByRole('button', { name: '邮件模板' })).toBeInTheDocument();
    expect(within(bar).getByRole('button', { name: '企业名片与记录' })).toBeInTheDocument();
    for (const bad of FORBIDDEN_EMBEDDED_WORDS) {
      expect(mountRoot.textContent).not.toContain(bad);
    }

    await user.click(within(bar).getByRole('button', { name: '企业名片与记录' }));
    const ledger = await screen.findByTestId('embedded-verification-ledger');
    expect(ledger).toHaveTextContent('企业名片与交接记录');
    for (const bad of FORBIDDEN_EMBEDDED_WORDS) {
      expect(ledger.textContent).not.toContain(bad);
    }
    expect(screen.queryByRole('button', { name: /新增 Bot|申请新 Bot|立即停用|批准激活/ })).not.toBeInTheDocument();

    // Clicking jump button triggers onNavigateToHostOrgBot
    await user.click(within(ledger).getByRole('button', { name: '前往组织管理' }));
    expect(onNavigateToHostOrgBot).toHaveBeenCalledTimes(1);

    // Passing legacy activeApp="bots" triggers onNavigateToHostOrgBot and NEVER renders Bot creation/approval forms
    rerender(
      <TorchlingMount
        adapter={adapter}
        hostMode="torchling-embedded"
        activeApp="bots"
        theme="light"
        onNavigateToHostOrgBot={onNavigateToHostOrgBot}
      />,
    );
    await waitFor(() => expect(onNavigateToHostOrgBot).toHaveBeenCalledTimes(2));
    // Host documentElement stays 'dark' even when controlled theme="light"
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(mountRoot).toHaveAttribute('data-theme', 'light');
    expect(screen.queryByRole('button', { name: /申请新 Bot|批准并开通独立邮箱|停用并生成交接/ })).not.toBeInTheDocument();

    // Switch back to mail and open MailTemplateStudioDialog -> verify flexbox centering + zero broken logo + enterprise orgName
    await user.click(within(bar).getByRole('tab', { name: '邮件' }));
    await user.click(within(bar).getByRole('button', { name: '邮件模板' }));
    const tplDialog = await screen.findByRole('dialog');
    expect(tplDialog.className).not.toContain('-translate-x-1/2');
    expect(tplDialog.className).not.toContain('-translate-y-1/2');
    const tplStage = tplDialog.closest('[data-testid="torchlink-dialog-stage"]') as HTMLElement;
    expect(tplStage).toBeTruthy();
    expect(tplStage.style.display).toBe('flex');
    const previewIframe = within(tplDialog).getByTitle('邮件视觉模板安全沙箱预览') as HTMLIFrameElement;
    await waitFor(() => {
      const srcDoc = previewIframe.getAttribute('srcdoc') || '';
      expect(srcDoc).toContain('示例企业有限公司');
      expect(srcDoc).not.toContain('/torchlink-logo.png');
    });
    await user.click(within(tplDialog).getByRole('button', { name: '关闭邮件模板管理' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

    // Open ComposeDialog -> verify dialog lives inside .torchlink-mount-root with controlled theme="light",
    // uses full-viewport flexbox centering stage, and has ZERO -translate-x-1/2 / -translate-y-1/2
    await user.click(await screen.findByRole('button', { name: '写邮件' }));
    const dialog = await screen.findByRole('dialog');
    const dialogThemedAncestor = dialog.closest('.torchlink-mount-root[data-theme="light"]');
    expect(dialogThemedAncestor).toBeTruthy();
    expect(dialog.className).not.toContain('-translate-x-1/2');
    expect(dialog.className).not.toContain('-translate-y-1/2');
    const composeStage = dialog.closest('[data-testid="torchlink-dialog-stage"]') as HTMLElement;
    expect(composeStage).toBeTruthy();
    expect(composeStage.style.display).toBe('flex');
    expect(composeStage.style.alignItems).toBe('center');
    expect(composeStage.style.justifyContent).toBe('center');
  });

  it('<BotCommunicationPassportCard /> 渲染独立邮箱、X.509 证书、电子名片与签名档实时预览，并在 canEdit=true 时完成编辑保存闭环', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    const bots = await adapter.listBots();
    const activeBot = bots.find((b) => b.status === 'active')!;
    const onOpenMail = vi.fn();

    // 1. Read-only mode (canEdit=false): hides edit button
    const { rerender } = render(
      <BotCommunicationPassportCard
        botId={activeBot.id}
        adapter={adapter}
        canEdit={false}
        onOpenMail={onOpenMail}
      />,
    );

    const card = await screen.findByTestId('bot-communication-passport-card');
    expect(card).toHaveTextContent('企业邮箱与电子名片');
    expect(card).toHaveTextContent('发件邮箱');
    expect(card).toHaveTextContent('安全证书');
    expect(card).toHaveTextContent('对外电子名片');
    expect(card).toHaveTextContent('历史交接记录');
    for (const forbidden of [
      '载入炬联工作区',
      '正在连接炬联',
      '对外核验与交接台账',
      '对外通信护照',
      '（只读）',
      '台账',
    ]) {
      expect(card.textContent).not.toContain(forbidden);
    }
    expect(card).toHaveTextContent(activeBot.mailbox);
    expect(within(card).getByTestId('passport-cert-fingerprint')).toBeInTheDocument();
    expect(within(card).getByTestId('passport-card-preview')).toBeInTheDocument();
    expect(within(card).getByTestId('passport-signature-preview')).toBeInTheDocument();
    expect(within(card).getByTestId('passport-verify-link')).toBeInTheDocument();
    expect(within(card).queryByTestId('passport-edit-card-btn')).not.toBeInTheDocument();

    await user.click(within(card).getByRole('button', { name: '打开邮箱' }));
    expect(onOpenMail).toHaveBeenCalledWith(activeBot.mailbox);

    // 2. Editable mode (canEdit=true): single entry opens BusinessCardStudioDialog, edits signature & saves in-place
    rerender(
      <BotCommunicationPassportCard
        botId={activeBot.id}
        adapter={adapter}
        canEdit
        theme="dark"
        onOpenMail={onOpenMail}
      />,
    );

    const editBtn = await screen.findByTestId('passport-edit-card-btn');
    expect(editBtn).toHaveTextContent('编辑名片与签名档');
    await user.click(editBtn);

    const studioDialog = await screen.findByRole('dialog');
    expect(studioDialog).toHaveTextContent('Bot 电子真名片视觉工作室');
    expect(studioDialog.className).not.toContain('-translate-x-1/2');
    expect(studioDialog.className).not.toContain('-translate-y-1/2');
    const studioStage = studioDialog.closest('[data-testid="torchlink-dialog-stage"]') as HTMLElement;
    expect(studioStage).toBeTruthy();
    expect(studioStage.style.display).toBe('flex');
    expect(studioStage.style.alignItems).toBe('center');
    expect(studioStage.style.justifyContent).toBe('center');
    const sigTextarea = within(studioDialog).getByLabelText('对外邮件签名档');
    await user.clear(sigTextarea);
    await user.type(sigTextarea, 'V2.5 全新对外签名档 · 仅限采购询价协同');

    await user.click(within(studioDialog).getByRole('button', { name: '保存为默认名片' }));

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(await screen.findByTestId('passport-signature-preview')).toHaveTextContent(
      'V2.5 全新对外签名档 · 仅限采购询价协同',
    );
  });

  it('V2.7 邮件信纸预览默认零相对路径裂图（渲染纯 HTML/CSS 品牌首字徽章）并正确显示企业中文名，显式 base64/https Logo 才输出 <img>', () => {
    const preset = createVisualPresetById('business_rfq', '示例企业有限公司');
    expect(preset.logoUrl).toBeUndefined();
    const html = compileVisualMailTemplateToHtml(preset);
    expect(html).toContain('示例企业有限公司');
    expect(html).not.toContain('src="/torchlink-logo.png"');
    expect(html).not.toContain('/torchlink-logo.png');
    expect(html).not.toContain('<img ');
    expect(html).toContain('>示</div>');

    // Legacy saved design carrying relative '/torchlink-logo.png' MUST ALSO strip broken <img> and render monogram badge
    const legacyHtml = compileVisualMailTemplateToHtml({
      ...preset,
      logoUrl: '/torchlink-logo.png',
    });
    expect(legacyHtml).not.toContain('/torchlink-logo.png');
    expect(legacyHtml).not.toContain('<img ');

    // Explicit base64 data URI logo renders <img>
    const dataLogo =
      'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';
    const customHtml = compileVisualMailTemplateToHtml({
      ...preset,
      logoUrl: dataLogo,
    });
    expect(customHtml).toContain(`<img src="${dataLogo}"`);
  });

  it('V2.7 MailTemplateStudioDialog 在 session.orgName 为裸租户 ID（tl3-local）时优先采用企业档案中文名（示例企业有限公司）', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    const origGetSessionMe = adapter.getSessionMe.bind(adapter);
    vi.spyOn(adapter, 'getSessionMe').mockImplementation(async () => {
      const base = await origGetSessionMe();
      return { ...base, orgName: 'tl3-local' };
    });

    render(<TorchlingMount adapter={adapter} hostMode="torchling-embedded" activeApp="mail" />);
    const bar = await screen.findByTestId('torchling-embedded-workspace-bar');
    await user.click(within(bar).getByRole('button', { name: '邮件模板' }));

    const tplDialog = await screen.findByRole('dialog');
    const previewIframe = within(tplDialog).getByTitle('邮件视觉模板安全沙箱预览') as HTMLIFrameElement;
    await waitFor(() => {
      const srcDoc = previewIframe.getAttribute('srcdoc') || '';
      expect(srcDoc).toContain('示例企业有限公司');
      expect(srcDoc).not.toContain('tl3-local');
      expect(srcDoc).not.toContain('/torchlink-logo.png');
    });
  });

  it('<BotCommunicationPassportCard botId="cuid_host_bot_01" /> 优先按 externalBotId 精准命中并渲染对外通信护照，且 MockDataAdapter 严格拦截重复 externalBotId', async () => {
    const adapter = new MockDataAdapter('normal_daily');
    const applied = await adapter.applyBotIdentity({
      name: '炬灵宿主直连采购 Bot',
      role: '询价专员',
      mailboxPrefix: 'cuid-host-01',
      allowed: ['一般商务询价与日程协调'],
      forbidden: ['严禁单方下单或留货'],
      externalBotId: '  cuid_host_bot_01  ',
    });
    expect(applied.externalBotId).toBe('cuid_host_bot_01');
    await expect(
      adapter.applyBotIdentity({
        name: '重复映射 Bot',
        role: '询价专员',
        mailboxPrefix: 'cuid-host-02',
        allowed: ['一般商务询价'],
        forbidden: ['严禁单方下单'],
        externalBotId: 'cuid_host_bot_01',
      }),
    ).rejects.toThrow(/externalBotId/);
    expect(await adapter.listBotIdentities({ externalBotId: 'cuid_not_found' })).toEqual([]);

    await adapter.approveBotIdentity(applied.id);

    const listIdentitiesSpy = vi.spyOn(adapter, 'listBotIdentities');

    render(
      <BotCommunicationPassportCard
        botId="cuid_host_bot_01"
        adapter={adapter}
        canEdit={false}
      />,
    );

    const card = await screen.findByTestId('bot-communication-passport-card');
    expect(card).toHaveTextContent('炬灵宿主直连采购 Bot');
    expect(card).toHaveTextContent(applied.mailbox);
    expect(within(card).getByTestId('passport-cert-fingerprint')).toBeInTheDocument();
    expect(within(card).getByTestId('passport-card-preview')).toBeInTheDocument();
    expect(within(card).getByTestId('passport-signature-preview')).toBeInTheDocument();
    // Strictly called targeted externalBotId query FIRST and needed ZERO full-list fallback!
    expect(listIdentitiesSpy).toHaveBeenCalledTimes(1);
    expect(listIdentitiesSpy).toHaveBeenCalledWith({ externalBotId: 'cuid_host_bot_01' });
  });

  it('createTorchlinkCalendarLayer 拉取只读外部邮件日程且严格保留外部忙闲 unknown 状态绝不视为空闲', async () => {
    const adapter = new MockDataAdapter('normal_daily');
    const layer = createTorchlinkCalendarLayer(adapter);

    const snapshot = await layer.fetchExternalEvents();
    expect(snapshot.doesNotOverrideHostTasks).toBe(true);
    expect(snapshot.events.length).toBeGreaterThan(0);
    expect(snapshot.events.every((e) => e.readOnlyInHostSchedule === true)).toBe(true);
    expect(snapshot.events.every((e) => e.source === 'torchlink_mail')).toBe(true);

    // Revoke private calendar auth -> external free/busy MUST preserve `unknown` and NEVER treat it as free!
    await adapter.setPrivateCalendarAuth('revoked');
    const freeBusy = await layer.fetchExternalFreeBusy({ inviteeEmail: 'sales@starlight.example' });
    expect(freeBusy.privateAuthRevoked).toBe(true);
    expect(freeBusy.hasUnknownSlots).toBe(true);
    expect(freeBusy.slots.some((s) => s.status === 'unknown')).toBe(true);
    for (const slot of freeBusy.slots) {
      if (slot.status === 'unknown') {
        expect(slot.isConfirmedFree).toBe(false);
      }
      // When private auth is revoked, ZERO slots may claim confirmed free / available
      expect(slot.status).not.toBe('available');
      expect(slot.isConfirmedFree).toBe(false);
    }
  });
});
