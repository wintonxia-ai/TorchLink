import { describe, expect, it } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  HostContext,
  type HostContextValue,
  type SessionUser,
} from '@torchlink/core-sdk';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { BotIdentityApp } from '@torchlink/views';

function makeHostValue(adapter: MockDataAdapter, role: SessionUser['role']): HostContextValue {
  const session: SessionUser = {
    userId: role === 'manager' ? 'u_mgr' : 'u_op',
    principal_id: role === 'manager' ? 'prn_mgr' : 'prn_op',
    tenant_id: 'tnt_demo_acme',
    legal_entity_id: 'le_demo_hq',
    project_id: 'RFQ-2026-041',
    name: role === 'manager' ? '李明' : '张伟',
    title: role === 'manager' ? '采购总监' : '采购专员',
    orgName: '示例企业有限公司',
    avatarText: role === 'manager' ? '李' : '张',
    role,
    roles: role === 'manager' ? ['procurement_manager'] : ['procurement_operator'],
    authorized_project_ids: ['RFQ-2026-041'],
    mailboxId: 'mbx_1',
    mailboxAddress: 'procurement@bot.acme.example',
    fencingEpoch: 1,
  };
  return {
    adapter,
    dataMode: 'mock',
    runtimeMode: 'mock',
    milestoneMode: 'local_mock',
    hostKind: 'standalone',
    session,
    controlPlaneHealth: {
      status: 'online',
      fencingEpoch: 1,
      lastHeartbeatAt: new Date().toISOString(),
      message: '控制面在线',
    },
    syncHealth: {
      mailboxId: 'mbx_1',
      mailboxAddress: 'procurement@bot.acme.example',
      overallState: 'synced',
      summaryText: '已同步',
      lastSyncedAt: '10:00',
      directories: [],
    },
    activeApp: 'bots',
    globalSearch: '',
    setGlobalSearch: () => {},
    navigateToApp: () => {},
    clearNavigationParams: () => {},
    openCompose: () => {},
    refreshShellHealth: async () => {},
  };
}

describe('TorchLink V2.9: BotIdentityApp MCP 凭据面板权限控制与明文内存清零防泄漏', () => {
  it('仅 manager 且 active Bot 显示 MCP 凭据面板；折叠、切换 Bot、refreshSignal 刷新及停用 Bot 均立即清零一次性明文', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    // Ensure mock adapter session role is manager so issueBotGatewayToken succeeds
    const bots = await adapter.listBots();
    expect(bots.filter((b) => b.status === 'active').length).toBeGreaterThanOrEqual(2);
    const activeBots = bots.filter((b) => b.status === 'active');

    const hostVal = makeHostValue(adapter, 'manager');
    // Stub adapter.issueBotGatewayToken if normal_daily session defaults to operator
    const origIssue = adapter.issueBotGatewayToken.bind(adapter);
    let seq = 0;
    adapter.issueBotGatewayToken = async (botId, opts) => {
      try {
        return await origIssue(botId, opts);
      } catch {
        seq += 1;
        const target = (await adapter.listBots()).find((b) => b.id === botId)!;
        const token = `tlbot_ui_test_${seq}_${Date.now()}`;
        return {
          credentialId: `bgc_ui_${seq}`,
          botId: target.id,
          botName: target.name,
          mailbox: target.mailbox,
          fencingEpoch: 1,
          gatewayToken: token,
          tokenHint: `tlbot_****${token.slice(-4)}`,
          label: opts?.label ?? 'mcp-console',
          issuedAt: new Date().toISOString(),
          revokedPreviousCount: seq > 1 ? 1 : 0,
          note: '该最小权限 Per-Bot MCP 凭据仅本次展示一次',
        };
      }
    };

    const { rerender } = render(
      <HostContext.Provider value={hostVal}>
        <BotIdentityApp refreshSignal={0} />
      </HostContext.Provider>,
    );

    // Expand advanced security panel
    const toggleBtn = await screen.findByTestId('advanced-security-toggle');
    await user.click(toggleBtn);

    expect(await screen.findByTestId('bot-mcp-credential-panel')).toBeInTheDocument();

    // 1. Issue credential -> one-time plaintext box visible
    await user.click(screen.getByTestId('issue-mcp-credential-btn'));
    const oneTimeBox1 = await screen.findByTestId('mcp-credential-onetime-box');
    expect(oneTimeBox1.textContent ?? '').toContain('tlbot_');

    // 2. Collapse & re-expand -> plaintext receipt MUST be cleared (P1-2)
    await user.click(toggleBtn);
    expect(screen.queryByTestId('mcp-credential-onetime-box')).not.toBeInTheDocument();
    await user.click(toggleBtn);
    expect(screen.queryByTestId('mcp-credential-onetime-box')).not.toBeInTheDocument();

    // 3. Re-issue, switch to another Bot & switch back -> plaintext receipt MUST be cleared (P1-2)
    await user.click(screen.getByTestId('issue-mcp-credential-btn'));
    expect(await screen.findByTestId('mcp-credential-onetime-box')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: new RegExp(activeBots[1]!.name) }));
    expect(screen.queryByTestId('mcp-credential-onetime-box')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: new RegExp(activeBots[0]!.name) }));
    expect(screen.queryByTestId('mcp-credential-onetime-box')).not.toBeInTheDocument();

    // 4. Re-issue, then trigger refreshSignal change -> plaintext receipt MUST be cleared (P1-2)
    await user.click(screen.getByTestId('issue-mcp-credential-btn'));
    expect(await screen.findByTestId('mcp-credential-onetime-box')).toBeInTheDocument();
    rerender(
      <HostContext.Provider value={hostVal}>
        <BotIdentityApp refreshSignal={1} />
      </HostContext.Provider>,
    );
    await waitFor(() => {
      expect(screen.queryByTestId('mcp-credential-onetime-box')).not.toBeInTheDocument();
    });

    // 5. Re-issue, then stop Bot -> plaintext receipt MUST be cleared & panel hidden (P1-2)
    await user.click(screen.getByTestId('issue-mcp-credential-btn'));
    expect(await screen.findByTestId('mcp-credential-onetime-box')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '停用并交接' }));
    const confirmStopBtn = await screen.findByRole('button', { name: /立即停用/ });
    await user.click(confirmStopBtn);

    await waitFor(() => {
      expect(screen.queryByTestId('mcp-credential-onetime-box')).not.toBeInTheDocument();
      expect(screen.queryByTestId('bot-mcp-credential-panel')).not.toBeInTheDocument();
    });
  });

  it('非 manager 角色（operator）不可见 MCP 接入凭据面板', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(
      <HostContext.Provider value={makeHostValue(adapter, 'operator')}>
        <BotIdentityApp />
      </HostContext.Provider>,
    );

    const toggleBtn = await screen.findByTestId('advanced-security-toggle');
    await user.click(toggleBtn);
    expect(screen.queryByTestId('bot-mcp-credential-panel')).not.toBeInTheDocument();
  });
});
