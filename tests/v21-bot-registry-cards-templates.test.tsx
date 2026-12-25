import { describe, expect, it, vi } from 'vitest';
import { render, screen, within, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { StandaloneShellApp } from '../apps/standalone-shell/src/App';

describe('TorchLink V2.1 前端闭环测试（Bot 在线申请与审批开箱 · 企业名片 · 电子名片签名档 · 邮件模板 · 多 Bot 筛选）', () => {
  it('企业对外身份介绍卡片与外部公开自述页预览（含诚实自述声明、零虚假绿勾）', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="bots" />);

    const entCard = await screen.findByLabelText('企业对外身份介绍');
    expect(within(entCard).getByText(/示例企业有限公司 · 企业对外身份介绍/)).toBeInTheDocument();
    expect(within(entCard).getByText('企业自述，未经第三方机构核验')).toBeInTheDocument();
    expect(within(entCard).getByText('bot.acme.example')).toBeInTheDocument();
    expect(within(entCard).getByText('021-0000-0000')).toBeInTheDocument();

    await user.click(within(entCard).getByRole('button', { name: '企业名片' }));
    const pubDialog = await screen.findByRole('dialog');
    await user.click(within(pubDialog).getByRole('tab', { name: '外部公开自述页预览' }));
    expect(
      await within(pubDialog).findByText(/本页信息为企业自述，未经第三方机构核验/),
    ).toBeInTheDocument();
    expect(within(pubDialog).getByText('rfq-01@bot.acme.example')).toBeInTheDocument();
    expect(within(pubDialog).getByText('followup-02@bot.acme.example')).toBeInTheDocument();
    await user.click(within(pubDialog).getByLabelText('关闭企业名片弹窗'));
  });

  it('Bot 在线申请（保留前缀拦截 + 独立前缀预览）-> 审批并自动开通邮箱 -> 签发一次性炬灵绑定凭证回执 -> 电子名片编辑', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="bots" />);

    await user.click(await screen.findByRole('button', { name: '申请新 Bot' }));
    const applyDialog = await screen.findByRole('dialog');

    // 1. Reserved prefix ('admin') is rejected with clear alert
    await user.type(within(applyDialog).getByLabelText('Bot 名称'), '储能询价新助手 Bot');
    const prefixInput = within(applyDialog).getByLabelText(/独立邮箱前缀/);
    await user.clear(prefixInput);
    await user.type(prefixInput, 'admin');
    expect(within(applyDialog).getByText('admin@bot.acme.example')).toBeInTheDocument();
    await user.click(within(applyDialog).getByRole('button', { name: '创建并提交审批' }));
    expect(await within(applyDialog).findByText(/系统保留邮局前缀/)).toBeInTheDocument();

    // 2. Valid unique prefix ('rfq-03') succeeds -> pending_approval
    await user.clear(prefixInput);
    await user.type(prefixInput, 'rfq-03');
    expect(within(applyDialog).getByText('rfq-03@bot.acme.example')).toBeInTheDocument();
    await user.click(within(applyDialog).getByRole('button', { name: '创建并提交审批' }));

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(await screen.findByText('待批准（不可代发）')).toBeInTheDocument();
    expect(screen.getByText('rfq-03@bot.acme.example')).toBeInTheDocument();

    // 3. Approve & provision mailbox -> Receipt dialog displays mailbox + one-time Torchling binding token
    await user.click(screen.getByRole('button', { name: '批准并自动开通邮箱' }));
    const receiptDialog = await screen.findByRole('dialog');
    expect(within(receiptDialog).getByText(/审批通过 · 独立邮箱已自动开通/)).toBeInTheDocument();
    expect(within(receiptDialog).getByText('rfq-03@bot.acme.example')).toBeInTheDocument();
    const tokenEl = within(receiptDialog).getByTestId('one-time-binding-token');
    const rawToken = tokenEl.textContent || '';
    expect(rawToken.startsWith('tlb_')).toBe(true);
    expect(within(receiptDialog).getByText(/绝非邮局 IMAP\/SMTP 直连密码/)).toBeInTheDocument();

    await user.click(within(receiptDialog).getByRole('button', { name: '一键复制' }));
    expect(within(receiptDialog).getByRole('button', { name: '已复制' })).toBeInTheDocument();
    await user.click(within(receiptDialog).getByRole('button', { name: '我已妥善保存并关闭' }));

    // After closing receipt, plaintext token is NOT shown anywhere; masked hint is shown in Business Card section
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(screen.queryByText(rawToken)).not.toBeInTheDocument();
    const cardSection = screen.getByLabelText('电子名片与签名档');
    expect(within(cardSection).getByText(/已签发一次性绑定凭证（tlb_\*\*\*\*/)).toBeInTheDocument();

    // 4. Edit Bot Business Card & Signature (inside unified 3-tab modal)
    await user.click(within(cardSection).getByRole('button', { name: '编辑电子名片' }));
    const botCardDialog = await screen.findByRole('dialog');
    await user.click(within(botCardDialog).getByRole('tab', { name: '签名档与落款' }));
    const sigTextarea = within(botCardDialog).getByLabelText('签名档文案');
    await user.clear(sigTextarea);
    await user.type(sigTextarea, '--\n储能询价新助手 Bot｜定制签名档\n独立核验总机：021-0000-0000');
    await user.click(within(botCardDialog).getByRole('button', { name: '保存电子名片' }));

    expect(await within(cardSection).findByText(/储能询价新助手 Bot｜定制签名档/)).toBeInTheDocument();
  });

  it('邮件模板管理 CRUD + ComposeDialog 套用模板（兼容多供应商重审锁）与 Bot 电子名片签名档自动附带/人类直发零混入', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    const preSendSpy = vi.spyOn(adapter, 'preSendCheck');
    render(<StandaloneShellApp adapter={adapter} initialApp="mail" />);

    // 1. Open Mail Templates dialog -> verify 4 preset templates -> create custom template -> delete it
    await user.click(await screen.findByRole('button', { name: '邮件模板' }));
    const tplDialog = await screen.findByRole('dialog');
    expect(await within(tplDialog).findByText('首轮询价函')).toBeInTheDocument();
    expect(within(tplDialog).getByText('技术澄清跟进')).toBeInTheDocument();
    expect(within(tplDialog).getByText('会议改期说明')).toBeInTheDocument();
    expect(within(tplDialog).getByText('Bot 换岗交接声明')).toBeInTheDocument();

    await user.type(within(tplDialog).getByLabelText('模板名称'), '补充质保确认函');
    await user.type(within(tplDialog).getByLabelText('主题模板'), '【质保确认】24个月整机质保条款补充确认');
    await user.type(
      within(tplDialog).getByLabelText('正文模板'),
      '您好，烦请以书面邮件确认本次修订报价仍适用 24 个月整机质保。',
    );
    await user.click(within(tplDialog).getByRole('button', { name: '保存模板' }));
    expect(await within(tplDialog).findByText('补充质保确认函')).toBeInTheDocument();

    await user.click(within(tplDialog).getByLabelText('删除模板 补充质保确认函'));
    await waitFor(() => {
      expect(within(tplDialog).queryByText('补充质保确认函')).not.toBeInTheDocument();
    });
    await user.click(within(tplDialog).getByLabelText('关闭邮件模板管理'));

    // 2. Open ComposeDialog: multi-vendor confirmed -> apply template -> MUST revoke confirmation & require recheck!
    await user.click(screen.getByRole('button', { name: '写邮件' }));
    const composeDialog = await screen.findByRole('dialog');
    await user.type(
      within(composeDialog).getByLabelText(/收件人/),
      'sales@starlight.example, quote@beichen.example',
    );
    await user.type(within(composeDialog).getByLabelText('主题'), '初始主题');
    await user.type(within(composeDialog).getByLabelText('正文'), '初始正文');

    expect(await within(composeDialog).findByText(/将分别发送 2 封/)).toBeInTheDocument();
    const tabs = within(composeDialog).getAllByRole('tab');
    await user.click(tabs[0]);
    await user.click(within(composeDialog).getByRole('button', { name: '本人确认本封' }));
    expect(within(tabs[0]).getByText('本人已确认')).toBeInTheDocument();

    // Apply '首轮询价函' template -> fills subject & body AND revokes prior confirmation!
    const tplSelect = within(composeDialog).getByLabelText('套用邮件模板');
    await user.selectOptions(tplSelect, 'tpl_rfq_first');
    expect(
      (within(composeDialog).getByLabelText('主题') as HTMLInputElement).value,
    ).toContain('500 kW 储能变流器技术参数与含税报价邀请');
    await waitFor(() => {
      expect(within(within(composeDialog).getAllByRole('tab')[0]).getByText('需重审')).toBeInTheDocument();
    });
    expect(within(composeDialog).getByRole('button', { name: '分别发送 2 封' })).toBeDisabled();

    // 3. Switch to single recipient & test Bot signature auto-append vs Human zero-leak
    await user.clear(within(composeDialog).getByLabelText(/收件人/));
    await user.type(within(composeDialog).getByLabelText(/收件人/), 'sales@starlight.example');

    // Human mode: no Bot signature checkbox and preSendCheck body has ZERO Bot signature
    expect(within(composeDialog).queryByLabelText('附带 Bot 电子名片签名档')).not.toBeInTheDocument();

    // Switch to Bot mode -> checkbox checked by default + preview shown + preSendCheck receives signature!
    await user.selectOptions(within(composeDialog).getByLabelText('发件身份'), 'bot');
    const sigCheckbox = (await within(composeDialog).findByLabelText(
      '附带 Bot 电子名片签名档',
    )) as HTMLInputElement;
    expect(sigCheckbox.checked).toBe(true);
    expect(within(composeDialog).getByTestId('compose-bot-signature-preview')).toHaveTextContent(
      'rfq-01@bot.acme.example',
    );
    await waitFor(() => {
      const lastCall = preSendSpy.mock.calls[preSendSpy.mock.calls.length - 1]?.[0];
      expect(lastCall?.senderMode).toBe('bot');
      expect(lastCall?.body).toContain('rfq-01@bot.acme.example');
    });

    // Switch to second Bot (b3: followup-02@) -> signature switches cleanly without stacking b2's signature!
    await user.selectOptions(within(composeDialog).getByLabelText('选择代发 Bot'), 'b3');
    await waitFor(() => {
      expect(within(composeDialog).getByTestId('compose-bot-signature-preview')).toHaveTextContent(
        'followup-02@bot.acme.example',
      );
      expect(within(composeDialog).getByTestId('compose-bot-signature-preview')).not.toHaveTextContent(
        'rfq-01@bot.acme.example',
      );
    });

    // Switch back to Human -> Bot signature disappears completely from preSendCheck
    await user.selectOptions(within(composeDialog).getByLabelText('发件身份'), 'human');
    await waitFor(() => {
      const lastCall = preSendSpy.mock.calls[preSendSpy.mock.calls.length - 1]?.[0];
      expect(lastCall?.senderMode).toBe('human');
      expect(lastCall?.body).not.toContain('followup-02@bot.acme.example');
      expect(lastCall?.body).not.toContain('rfq-01@bot.acme.example');
    });

    preSendSpy.mockRestore();
  }, 15_000);

  it('MailApp 单账户多 Bot 独立前缀统一筛选胶囊条精准过滤会话并同步选中详情', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    // Pre-send 1 human-direct email in Sent folder so Sent contains both b2 (m4) and human-direct thread
    const check = await adapter.preSendCheck({
      senderMode: 'human',
      recipients: ['sales@starlight.example'],
      subject: '人类直发商务核实函',
      body: '此邮件由采购经办本人直接发出，不经 Bot 代理。',
      attachments: [],
    });
    const freeze = check.primaryFreeze!;
    await adapter.sendMailAction(freeze.actionId, {
      approval_id: freeze.approvalId,
      expected_binding_digest: freeze.bindingDigest,
      idempotency_key: 'idem_human_direct_filter_test',
      fencing_epoch: freeze.fencingEpoch,
    });

    render(<StandaloneShellApp adapter={adapter} initialApp="mail" />);

    const scopeSelect = (await screen.findByTestId('mail-bot-filter-select')) as HTMLSelectElement;
    expect(scopeSelect.value).toBe('all');
    await waitFor(() => {
      const optionTexts = Array.from(scopeSelect.options).map((o) => o.textContent ?? '');
      expect(optionTexts).toContain('全部邮箱（汇总）');
      expect(optionTexts.some((t) => /^个人主邮箱 · procurement$/.test(t))).toBe(true);
      expect(optionTexts.some((t) => t.includes('· rfq-01') && !t.includes('rfq-01@'))).toBe(true);
      expect(optionTexts.some((t) => t.includes('· followup-02') && !t.includes('followup-02@'))).toBe(
        true,
      );
    });
    // Duplicate bottom-left Bot list is permanently removed
    expect(screen.queryByRole('group', { name: '多 Bot 邮箱统一筛选' })).not.toBeInTheDocument();

    // Filter inbox to followup-02 (b3, 0 threads) -> linked inbox count drops to 0 & reader clears stale detail!
    const b3Option = Array.from(scopeSelect.options).find((o) =>
      (o.textContent ?? '').includes('· followup-02'),
    )!;
    await user.selectOptions(scopeSelect, b3Option.value);
    expect(await screen.findByText('当前无可展示的邮件')).toBeInTheDocument();
    const mailNav = screen.getByRole('navigation', { name: '邮件目录' });
    expect(within(mailNav).getByRole('button', { name: /收件箱\s*0/ })).toBeInTheDocument();

    // Switch to Sent folder with 全部邮箱（汇总）: contains both Bot (m4) and Human-direct thread
    await user.click(within(mailNav).getByRole('button', { name: /已发送/ }));
    await user.selectOptions(scopeSelect, 'all');
    expect(await screen.findByRole('heading', { name: '人类直发商务核实函' })).toBeInTheDocument();
    expect(screen.getByText(/经办交接说明：示例企业设备采购岗/)).toBeInTheDocument();
    expect(within(mailNav).getByRole('button', { name: /已发送\s*2/ })).toBeInTheDocument();

    // Filter Sent to rfq-01 (b2) -> shows Bot thread, hides Human-direct thread, linked Sent count becomes 1
    const b2Option = Array.from(scopeSelect.options).find((o) =>
      (o.textContent ?? '').includes('· rfq-01'),
    )!;
    await user.selectOptions(scopeSelect, b2Option.value);
    expect(
      await screen.findByRole('heading', { name: /经办交接说明：示例企业设备采购岗/ }),
    ).toBeInTheDocument();
    expect(screen.queryByText('人类直发商务核实函')).not.toBeInTheDocument();
    expect(within(mailNav).getByRole('button', { name: /已发送\s*1/ })).toBeInTheDocument();

    // Filter Sent to 个人主邮箱 -> shows Human-direct thread, hides Bot thread, linked Sent count stays 1
    await user.selectOptions(scopeSelect, 'human');
    expect(await screen.findByRole('heading', { name: '人类直发商务核实函' })).toBeInTheDocument();
    expect(screen.queryByText(/经办交接说明：示例企业设备采购岗/)).not.toBeInTheDocument();
    expect(within(mailNav).getByRole('button', { name: /已发送\s*1/ })).toBeInTheDocument();
  });

  it('[P1-5] ComposeDialog 多供应商逐封确认后切发件身份/切 Bot/开关签名档立即撤回确认并禁发，且单封定制正文切回人类无残留、切另一 Bot 仅带 1 份新签名', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    const preSendSpy = vi.spyOn(adapter, 'preSendCheck');
    render(<StandaloneShellApp adapter={adapter} initialApp="mail" />);

    await user.click(await screen.findByRole('button', { name: '写邮件' }));
    const dialog = await screen.findByRole('dialog');

    await user.type(
      within(dialog).getByLabelText(/收件人/),
      'sales@starlight.example, quote@beichen.example',
    );
    await user.type(within(dialog).getByLabelText('主题'), '双供应商签名隔离回归');
    await user.type(within(dialog).getByLabelText('正文'), '共用纯正文内容');

    expect(await within(dialog).findByText(/将分别发送 2 封/)).toBeInTheDocument();
    const confirmAll = async () => {
      const allTabs = within(dialog).getAllByRole('tab');
      for (const tab of allTabs) {
        await user.click(tab);
        const recheckBtn = within(dialog).queryByRole('button', { name: '重新核查本封' });
        if (recheckBtn) {
          await user.click(recheckBtn);
        } else {
          const confirmBtn = within(dialog).queryByRole('button', { name: '本人确认本封' });
          if (confirmBtn) await user.click(confirmBtn);
        }
      }
    };

    // 1. Confirm both vendors in Human mode -> Send enabled
    await confirmAll();
    const sendBtn = within(dialog).getByRole('button', { name: '分别发送 2 封' });
    await waitFor(() => expect(sendBtn).toBeEnabled());

    // 2. Switch senderMode human -> bot (b2) -> MUST revoke confirmations and disable Send!
    await user.selectOptions(within(dialog).getByLabelText('发件身份'), 'bot');
    await waitFor(() => {
      expect(within(dialog).getByRole('button', { name: '分别发送 2 封' })).toBeDisabled();
      expect(within(within(dialog).getAllByRole('tab')[0]).getByText('需重审')).toBeInTheDocument();
    });

    // Customize vendor A's body while in Bot b2 mode -> textarea MUST hold PURE body (no b2 signature baked in!)
    const tabsInBotMode = within(dialog).getAllByRole('tab');
    await user.click(tabsInBotMode[0]);
    const vendorBodyInput = within(dialog).getByLabelText('本封独立正文') as HTMLTextAreaElement;
    expect(vendorBodyInput.value).toBe('共用纯正文内容');
    expect(vendorBodyInput.value).not.toContain('rfq-01@bot.acme.example');
    await user.clear(vendorBodyInput);
    await user.type(vendorBodyInput, '仅发给恒星的独立纯正文');

    // Reconfirm all in Bot b2 mode -> Send enabled
    await confirmAll();
    await waitFor(() => expect(within(dialog).getByRole('button', { name: '分别发送 2 封' })).toBeEnabled());

    // 3. Toggle Bot signature OFF -> MUST revoke confirmations and disable Send!
    await user.click(within(dialog).getByLabelText('附带 Bot 电子名片签名档'));
    await waitFor(() => {
      expect(within(dialog).getByRole('button', { name: '分别发送 2 封' })).toBeDisabled();
    });

    // Turn signature back ON and reconfirm -> then switch Bot b2 -> b3 -> MUST revoke confirmations & carry ONLY 1 b3 signature (ZERO b2 residue)!
    await user.click(within(dialog).getByLabelText('附带 Bot 电子名片签名档'));
    await confirmAll();
    await waitFor(() => expect(within(dialog).getByRole('button', { name: '分别发送 2 封' })).toBeEnabled());

    await user.selectOptions(within(dialog).getByLabelText('选择代发 Bot'), 'b3');
    await waitFor(() => {
      expect(within(dialog).getByRole('button', { name: '分别发送 2 封' })).toBeDisabled();
      const lastCall = preSendSpy.mock.calls[preSendSpy.mock.calls.length - 1]?.[0];
      const vendorABody = lastCall?.perVendorOverrides?.['sales@starlight.example']?.body ?? '';
      expect(vendorABody).toContain('仅发给恒星的独立纯正文');
      expect(vendorABody).toContain('followup-02@bot.acme.example');
      expect(vendorABody).not.toContain('rfq-01@bot.acme.example');
      expect(vendorABody.split('followup-02@bot.acme.example').length - 1).toBe(1);
    });

    // 4. Switch back to Human -> vendor A keeps pure customized body with ZERO Bot signature residue!
    await user.selectOptions(within(dialog).getByLabelText('发件身份'), 'human');
    await waitFor(() => {
      const lastCall = preSendSpy.mock.calls[preSendSpy.mock.calls.length - 1]?.[0];
      const vendorABody = lastCall?.perVendorOverrides?.['sales@starlight.example']?.body ?? '';
      expect(vendorABody).toBe('仅发给恒星的独立纯正文');
      expect(vendorABody).not.toContain('followup-02@bot.acme.example');
      expect(vendorABody).not.toContain('rfq-01@bot.acme.example');
    });

    preSendSpy.mockRestore();
  }, 15000);

  it('[P1-6] 绑定正式国家智能体编码（AIC）后 9 级 AIC 预留位徽章实时更新为已正式绑定', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="bots" />);

    const cardSection = await screen.findByLabelText('电子名片与签名档');
    expect(within(cardSection).queryByText(/国标 9 级 AIC 预留位/)).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /身份编码与对外核验设置/ }));
    const aicPanel = await screen.findByTestId('aic-verification-panel');
    expect(within(aicPanel).getByText(/国标 9 级 AIC 预留位：待官方 ARSP 申领/)).toBeInTheDocument();

    await user.type(screen.getByLabelText('正式国家身份码'), 'ARSP-2026-880199');
    await user.type(screen.getByLabelText('ARSP 颁发机构'), '国家权威注册机构 ARSP-01');
    await user.type(screen.getByLabelText('ARSP 颁发凭证编号'), 'CERT-ARSP-2026-8801');
    await user.click(screen.getByRole('button', { name: '校验凭证并绑定' }));

    expect(await within(aicPanel).findByText(/国标 9 级 AIC 预留位：已正式绑定/)).toBeInTheDocument();
  });
});
