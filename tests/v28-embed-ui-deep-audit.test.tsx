import fs from 'node:fs';
import path from 'node:path';
import postcss from 'postcss';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { formatHumanDisplayName } from '@torchlink/views';
import { BotCommunicationPassportCard, TorchlingMount } from '@torchlink/torchling-mount';
import { StandaloneShellApp } from '../apps/standalone-shell/src/App';

function hexToRgb(hex: string): [number, number, number] {
  const clean = hex.trim().replace(/^#/, '');
  if (clean.length === 3) {
    return [
      parseInt(clean[0] + clean[0], 16),
      parseInt(clean[1] + clean[1], 16),
      parseInt(clean[2] + clean[2], 16),
    ];
  }
  const n = parseInt(clean.slice(0, 6), 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

function relativeLuminanceRgb([r, g, b]: [number, number, number]): number {
  const [rl, gl, bl] = [r, g, b].map((channel) => {
    const s = channel / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * rl + 0.7152 * gl + 0.0722 * bl;
}

function relativeLuminance(hex: string): number {
  return relativeLuminanceRgb(hexToRgb(hex));
}

function wcagContrastRatioRgb(fg: [number, number, number], bg: [number, number, number]): number {
  const l1 = relativeLuminanceRgb(fg);
  const l2 = relativeLuminanceRgb(bg);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

function wcagContrastRatio(fgHex: string, bgHex: string): number {
  return wcagContrastRatioRgb(hexToRgb(fgHex), hexToRgb(bgHex));
}

function parseRgba(value: string): [number, number, number, number] {
  const m = value
    .trim()
    .match(/^rgba?\(\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)(?:\s*,\s*(\d+(?:\.\d+)?))?\s*\)$/i);
  if (!m) {
    throw new Error(`Unable to parse rgba value: ${value}`);
  }
  return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])];
}

function compositeRgbaOverHex(rgbaValue: string, baseHex: string): [number, number, number] {
  const [fr, fg, fb, alpha] = parseRgba(rgbaValue);
  const [br, bg, bb] = hexToRgb(baseHex);
  return [
    fr * alpha + br * (1 - alpha),
    fg * alpha + bg * (1 - alpha),
    fb * alpha + bb * (1 - alpha),
  ];
}

function extractCssVarsForSelector(cssText: string, selectorMatch: RegExp): Record<string, string> {
  const root = postcss.parse(cssText);
  const vars: Record<string, string> = {};
  root.walkRules((rule) => {
    if (rule.selectors.some((sel) => selectorMatch.test(sel))) {
      rule.walkDecls(/^--/, (decl) => {
        vars[decl.prop] = decl.value.trim();
      });
    }
  });
  return vars;
}

describe('TorchLink V2.8：嵌入邮件组件 UI 深检 4 项精修（UI-003 / UI-013 / UI-014 / UI-015）', () => {
  afterEach(() => {
    document.documentElement.dataset.torchlingTheme = 'v3';
    document.documentElement.dataset.theme = 'light';
    document.documentElement.style.colorScheme = 'light';
    vi.restoreAllMocks();
  });

  it('UI-003：单发件身份占满整行、脱敏 local-user-0 显示「本人」+完整邮箱；多发件身份完整邮箱独立成行不截断', async () => {
    expect(formatHumanDisplayName('local-user-0', 'local-user-0')).toBe('本人');
    expect(formatHumanDisplayName('usr_9081', 'usr_9081')).toBe('本人');
    expect(formatHumanDisplayName('user-dev-01', 'u1')).toBe('本人');
    expect(formatHumanDisplayName('Tester_01', 'tester_01')).toBe('本人');
    expect(formatHumanDisplayName('', 'u1')).toBe('本人');
    expect(formatHumanDisplayName('林晓峰', 'u_lin_01')).toBe('林晓峰');

    const user = userEvent.setup();

    // 1. Single sender identity (0 bots) + raw internal technical name `local-user-0`
    const singleAdapter = new MockDataAdapter('normal_daily');
    const origGetSessionMe = singleAdapter.getSessionMe.bind(singleAdapter);
    vi.spyOn(singleAdapter, 'getSessionMe').mockImplementation(async () => {
      const base = await origGetSessionMe();
      return {
        ...base,
        userId: 'local-user-0',
        name: 'local-user-0',
        mailboxAddress: 'local-user-0@enterprise-very-long-domain.torchling.example',
      };
    });
    vi.spyOn(singleAdapter, 'listBots').mockResolvedValue([]);

    const { unmount } = render(
      <TorchlingMount adapter={singleAdapter} hostMode="torchling-embedded" activeApp="mail" />,
    );

    await screen.findByRole('heading', { name: /两台 500 kW 储能变流器报价修订/ });
    await user.click(screen.getByRole('button', { name: '写邮件' }));

    const singleDialog = await screen.findByRole('dialog');
    const singleSenderBox = await within(singleDialog).findByTestId('compose-single-sender-identity');
    expect(singleSenderBox.className).toContain('w-full');
    expect(singleSenderBox.closest('.sm\\:grid-cols-2')).toBeNull();
    expect(singleSenderBox).toHaveTextContent('本人');
    // Display name must NOT leak `local-user-0` separately from the mailbox address
    const senderAddr = within(singleSenderBox).getByTestId('compose-sender-address');
    expect(senderAddr).toHaveTextContent('local-user-0@enterprise-very-long-domain.torchling.example');
    expect(senderAddr.className).toContain('break-all');
    // The badge text itself is '本人', never 'local-user-0'
    expect(singleSenderBox.querySelector('span')?.textContent?.trim()).toBe('本人');

    await user.click(within(singleDialog).getByRole('button', { name: '关闭写信窗口' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    unmount();

    // 2. Multiple sender identities (human + active bots) -> selector uses full row in human mode + dedicated full-width email row
    const multiAdapter = new MockDataAdapter('normal_daily');
    const origMultiSession = multiAdapter.getSessionMe.bind(multiAdapter);
    vi.spyOn(multiAdapter, 'getSessionMe').mockImplementation(async () => {
      const base = await origMultiSession();
      return {
        ...base,
        userId: 'local-user-0',
        name: 'local-user-0',
        mailboxAddress: 'procurement.lead@acme-energy-group.example',
      };
    });

    render(<TorchlingMount adapter={multiAdapter} hostMode="torchling-embedded" activeApp="mail" />);
    await screen.findByRole('heading', { name: /两台 500 kW 储能变流器报价修订/ });
    await user.click(screen.getByRole('button', { name: '写邮件' }));

    const multiDialog = await screen.findByRole('dialog');
    const selectorRow = await within(multiDialog).findByTestId('compose-sender-selector-row');
    expect(selectorRow.className).not.toContain('sm:grid-cols-2');
    const senderSelect = within(multiDialog).getByLabelText('发件身份') as HTMLSelectElement;
    expect(senderSelect.options[0].textContent).toContain('本人');
    expect(senderSelect.options[0].textContent).not.toContain('local-user-0');

    const addressRow = within(multiDialog).getByTestId('compose-sender-address');
    expect(addressRow).toHaveTextContent('procurement.lead@acme-energy-group.example');
    expect(addressRow.querySelector('.break-all')).toBeTruthy();

    // Switch to Bot sender -> full bot mailbox rendered on its own full-width line
    await user.selectOptions(senderSelect, 'bot');
    expect(selectorRow.className).toContain('sm:grid-cols-2');
    await waitFor(() => {
      expect(within(multiDialog).getByTestId('compose-sender-address')).toHaveTextContent(
        /@bot\.acme\.example/,
      );
    });
  });

  it('UI-013：0 联系人仅展示 1 处清晰来源空态、无「调整搜索条件」、隐藏右侧空详情；分组空态一键回全部；有搜索词才显示清除搜索', async () => {
    const user = userEvent.setup();

    // 1. Truly 0 contacts globally
    const emptyAdapter = new MockDataAdapter('normal_daily');
    vi.spyOn(emptyAdapter, 'listContacts').mockResolvedValue([]);

    const { unmount } = render(
      <TorchlingMount adapter={emptyAdapter} hostMode="torchling-embedded" activeApp="contacts" />,
    );

    const emptyState = await screen.findByTestId('contacts-empty-state');
    expect(emptyState).toHaveTextContent('暂无联系人');
    expect(emptyState).toHaveTextContent(/收发外部往来邮件.*协作 Bot/);
    expect(document.body.textContent).not.toContain('调整搜索条件');
    expect(screen.queryByLabelText('联系人详情')).not.toBeInTheDocument();
    expect(screen.queryByText('未选中联系人')).not.toBeInTheDocument();
    expect(screen.queryByText(/请选择一位联系人/)).not.toBeInTheDocument();
    unmount();

    // 2. Non-zero contacts globally, but one group (external bot) is empty
    const groupAdapter = new MockDataAdapter('normal_daily');
    const allContacts = await groupAdapter.listContacts({ group: 'all' });
    const vendorsOnly = allContacts.filter((c) => c.group === 'vendor');
    vi.spyOn(groupAdapter, 'listContacts').mockImplementation(async (params) => {
      if (!params?.group || params.group === 'all') return vendorsOnly;
      return vendorsOnly.filter((c) => c.group === params.group);
    });

    const { unmount: unmountGroup } = render(
      <TorchlingMount adapter={groupAdapter} hostMode="torchling-embedded" activeApp="contacts" />,
    );

    await screen.findByLabelText('联系人详情');
    const groupNav = screen.getByLabelText('联系人分组');
    await user.click(within(groupNav).getByRole('button', { name: /外部 Bot/ }));

    const groupEmpty = await screen.findByTestId('contacts-group-empty-state');
    expect(groupEmpty).toHaveTextContent('暂无联系人');
    expect(groupEmpty.textContent).not.toContain('搜索条件');
    expect(screen.queryByLabelText('联系人详情')).not.toBeInTheDocument();

    await user.click(within(groupEmpty).getByRole('button', { name: '查看全部联系人' }));
    expect(await screen.findByLabelText('联系人详情')).toBeInTheDocument();
    unmountGroup();

    // 3. Non-empty search query with 0 matches -> shows search empty state + clear search button
    const searchAdapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={searchAdapter} initialApp="contacts" />);
    await screen.findByLabelText('联系人详情');

    const searchInput = screen.getByLabelText('全局搜索');
    await user.type(searchInput, '绝对查无此人XYZ');
    const searchEmpty = await screen.findByTestId('contacts-search-empty-state');
    expect(searchEmpty).toHaveTextContent('清除搜索');

    await user.click(within(searchEmpty).getByRole('button', { name: '清除搜索' }));
    await waitFor(() => {
      expect((searchInput as HTMLInputElement).value).toBe('');
      expect(screen.queryByTestId('contacts-search-empty-state')).not.toBeInTheDocument();
    });
  });

  it('UI-014：亮色/暗色弱文字与主按钮令牌严格满足 WCAG >= 4.5:1（远超 4.3:1 门槛），且作用域规则优先级盖过宿主旧 [data-theme]', () => {
    const embedThemeCss = fs.readFileSync(
      path.resolve(process.cwd(), 'packages/views/src/styles/torchlink-theme.css'),
      'utf8',
    );
    const standaloneThemeCss = fs.readFileSync(
      path.resolve(process.cwd(), 'apps/standalone-shell/src/styles/standalone-theme.css'),
      'utf8',
    );

    // Must NOT gate Scheme A tokens behind :not([data-host-tokens='inherited']) so host legacy [data-theme] cannot override
    expect(embedThemeCss).not.toContain(":not([data-host-tokens='inherited'])");
    expect(embedThemeCss).toContain(".torchlink-mount-root[data-torchling-theme='v3'][data-theme='light']");
    expect(embedThemeCss).toContain(".torchlink-mount-root[data-torchling-theme='v3'][data-theme='dark']");

    const lightBgs = ['#ffffff', '#faf9f7', '#f2f0ec'];
    const darkBgs = ['#0f1115', '#14171c', '#1b1f27'];

    const embedLight = extractCssVarsForSelector(
      embedThemeCss,
      /\.torchlink-mount-root\[data-torchling-theme='v3'\]\[data-theme='light'\]/,
    );
    const embedDark = extractCssVarsForSelector(
      embedThemeCss,
      /\.torchlink-mount-root\[data-torchling-theme='v3'\]\[data-theme='dark'\]/,
    );
    const standaloneLight = extractCssVarsForSelector(
      standaloneThemeCss,
      /:root\[data-torchling-theme='v3'\]\[data-theme='light'\]/,
    );
    const standaloneDark = extractCssVarsForSelector(
      standaloneThemeCss,
      /:root\[data-torchling-theme='v3'\]\[data-theme='dark'\]/,
    );

    for (const lightVars of [embedLight, standaloneLight]) {
      expect(lightVars['--faint-foreground']).toMatch(/^#[0-9a-f]{6}$/i);
      expect(lightVars['--muted-foreground']).toMatch(/^#[0-9a-f]{6}$/i);
      for (const bg of lightBgs) {
        expect(wcagContrastRatio(lightVars['--faint-foreground'], bg)).toBeGreaterThanOrEqual(4.5);
        expect(wcagContrastRatio(lightVars['--muted-foreground'], bg)).toBeGreaterThanOrEqual(4.5);
        // RGBA alpha-composited contrast for --gold-fg & --sidebar-accent-foreground over --primary-soft
        const compositedPrimarySoft = compositeRgbaOverHex(lightVars['--primary-soft'], bg);
        expect(
          wcagContrastRatioRgb(hexToRgb(lightVars['--gold-fg']), compositedPrimarySoft),
        ).toBeGreaterThanOrEqual(4.5);
        expect(
          wcagContrastRatioRgb(
            hexToRgb(lightVars['--sidebar-accent-foreground']),
            compositedPrimarySoft,
          ),
        ).toBeGreaterThanOrEqual(4.5);
      }
      // RGBA alpha-composited contrast for --jade-fg over --jade-bg on selected row (#e8e6e1) & light surfaces
      for (const bg of ['#e8e6e1', ...lightBgs]) {
        const compositedJade = compositeRgbaOverHex(lightVars['--jade-bg'], bg);
        expect(
          wcagContrastRatioRgb(hexToRgb(lightVars['--jade-fg']), compositedJade),
        ).toBeGreaterThanOrEqual(4.5);
      }
      expect(lightVars['--primary'].toLowerCase()).toBe('#b45309');
      expect(lightVars['--primary-hover'].toLowerCase()).toBe('#92400e');
      expect(lightVars['--primary-foreground'].toLowerCase()).toBe('#ffffff');
      expect(
        wcagContrastRatio(lightVars['--primary-foreground'], lightVars['--primary']),
      ).toBeGreaterThanOrEqual(4.5);
    }

    for (const darkVars of [embedDark, standaloneDark]) {
      expect(darkVars['--faint-foreground']).toMatch(/^#[0-9a-f]{6}$/i);
      expect(darkVars['--muted-foreground']).toMatch(/^#[0-9a-f]{6}$/i);
      for (const bg of darkBgs) {
        expect(wcagContrastRatio(darkVars['--faint-foreground'], bg)).toBeGreaterThanOrEqual(4.5);
        expect(wcagContrastRatio(darkVars['--muted-foreground'], bg)).toBeGreaterThanOrEqual(4.5);
        const compositedDarkPrimarySoft = compositeRgbaOverHex(darkVars['--primary-soft'], bg);
        expect(
          wcagContrastRatioRgb(hexToRgb(darkVars['--gold-fg']), compositedDarkPrimarySoft),
        ).toBeGreaterThanOrEqual(4.5);
        expect(
          wcagContrastRatioRgb(
            hexToRgb(darkVars['--sidebar-accent-foreground']),
            compositedDarkPrimarySoft,
          ),
        ).toBeGreaterThanOrEqual(4.5);
      }
      expect(darkVars['--dialog'].toLowerCase()).toBe('#1b1f27');
      expect(darkVars['--card'].toLowerCase()).toBe('#1b1f27');
      expect(darkVars['--primary'].toLowerCase()).toBe('#f59e0b');
      expect(darkVars['--primary-hover'].toLowerCase()).toBe('#fbbf24');
      expect(darkVars['--primary-foreground'].toLowerCase()).toBe('#0f1115');
      expect(darkVars['--overlay']).toBe('rgba(5, 6, 9, 0.66)');
      expect(
        wcagContrastRatio(darkVars['--primary-foreground'], darkVars['--primary']),
      ).toBeGreaterThanOrEqual(4.5);
    }

    // Zero same-element pairing of bg-[var(--primary-soft)] with low-contrast text-[var(--primary)]
    const guardedSources = [
      'packages/torchling-mount/src/TorchlingMount.tsx',
      'packages/views/src/components/ComposeDialog.tsx',
      'apps/standalone-shell/src/App.tsx',
      'packages/views/src/views/CalendarApp.tsx',
    ];
    for (const relPath of guardedSources) {
      const src = fs.readFileSync(path.resolve(process.cwd(), relPath), 'utf8');
      expect(src).not.toMatch(/bg-\[var\(--primary-soft\)\][^"'`\n]*text-\[var\(--primary\)\]/);
      expect(src).not.toMatch(/text-\[var\(--primary\)\][^"'`\n]*bg-\[var\(--primary-soft\)\]/);
    }

    // Zero legacy #232323 anywhere in embed/standalone theme CSS
    expect(embedThemeCss).not.toContain('#232323');
    expect(standaloneThemeCss).not.toContain('#232323');
  });

  it('UI-015：邮件/模板/名片弹窗全面对齐 DS 3.0（16px 圆角、#1B1F27 底色、66% 遮罩、暖琥珀主按钮），AI 区零青绿边框与多层套框，保留信纸白底与 Flexbox 居中红线', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    document.documentElement.dataset.theme = 'dark';

    const { unmount } = render(
      <TorchlingMount adapter={adapter} hostMode="torchling-embedded" activeApp="mail" />,
    );
    await screen.findByRole('heading', { name: /两台 500 kW 储能变流器报价修订/ });

    // 1. ComposeDialog
    await user.click(screen.getByRole('button', { name: '写邮件' }));
    const composeDialog = await screen.findByRole('dialog');
    expect(composeDialog.className).toContain('rounded-2xl');
    expect(composeDialog.className).toContain('bg-[var(--dialog)]');
    expect(composeDialog.className).not.toContain('rounded-[14px]');
    expect(composeDialog.className).not.toContain('-translate-x-1/2');
    expect(composeDialog.className).not.toContain('-translate-y-1/2');
    expect(composeDialog.closest('.torchlink-mount-root')).toHaveAttribute('data-theme', 'dark');
    expect(composeDialog.closest('.torchlink-mount-root')).toHaveAttribute(
      'data-torchling-theme',
      'v3',
    );
    const sendBtn = within(composeDialog).getByRole('button', { name: '发送邮件' });
    expect(sendBtn.className).toContain('bg-[var(--primary)]');
    expect(sendBtn.className).toContain('text-[var(--primary-foreground)]');
    await user.click(within(composeDialog).getByRole('button', { name: '关闭写信窗口' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

    // 2. MailTemplateStudioDialog
    const bar = screen.getByTestId('torchling-embedded-workspace-bar');
    await user.click(within(bar).getByRole('button', { name: '邮件模板' }));
    const tplDialog = await screen.findByRole('dialog');
    expect(tplDialog.className).toContain('rounded-2xl');
    expect(tplDialog.className).toContain('bg-[var(--dialog)]');
    expect(tplDialog.className).not.toContain('rounded-[14px]');
    expect(tplDialog.className).not.toContain('-translate-x-1/2');
    expect(tplDialog.closest('.torchlink-mount-root')).toHaveAttribute('data-theme', 'dark');

    // AI zone: zero teal/emerald/jade border classes and zero outer full border around the AI box
    const aiZone = within(tplDialog).getByTestId('template-ai-section');
    expect(aiZone.className).not.toMatch(/\bborder\b|jade-border|jade-bg|emerald-|teal-|cyan-/);
    const aiInput = within(aiZone).getByLabelText('AI 邮件版式提示词');
    expect(aiInput.className).toContain('border-[var(--input)]');

    // Primary save CTA uses DS 3.0 primary tokens
    const saveTplBtn = within(tplDialog).getByRole('button', { name: '保存模板' });
    expect(saveTplBtn.className).toContain('bg-[var(--primary)]');
    expect(saveTplBtn.className).toContain('text-[var(--primary-foreground)]');

    // Letter paper preview preserves white paper background
    const previewIframe = within(tplDialog).getByTitle('邮件视觉模板安全沙箱预览');
    expect(previewIframe.className).toContain('bg-white');

    await user.click(within(tplDialog).getByRole('button', { name: '关闭邮件模板管理' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    unmount();

    // 3. BusinessCardStudioDialog via BotCommunicationPassportCard
    const bots = await adapter.listBots();
    const activeBot = bots.find((b) => b.status === 'active')!;
    render(
      <BotCommunicationPassportCard botId={activeBot.id} adapter={adapter} canEdit theme="dark" />,
    );
    await user.click(await screen.findByTestId('passport-edit-card-btn'));
    const cardDialog = await screen.findByRole('dialog');
    expect(cardDialog.className).toContain('rounded-2xl');
    expect(cardDialog.className).toContain('bg-[var(--dialog)]');
    expect(cardDialog.className).not.toContain('rounded-[14px]');
    expect(cardDialog.className).not.toContain('-translate-x-1/2');
    const cardAiZone = within(cardDialog).getByTestId('card-ai-section');
    expect(cardAiZone.className).not.toMatch(/\bborder\b|jade-border|jade-bg|emerald-|teal-|cyan-/);
    const saveCardBtn = within(cardDialog).getByRole('button', { name: '保存为默认名片' });
    expect(saveCardBtn.className).toContain('bg-[var(--primary)]');
    expect(saveCardBtn.className).toContain('text-[var(--primary-foreground)]');
  });
});
