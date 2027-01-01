import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { HostContext, type HostContextValue, type SessionUser } from '@torchlink/core-sdk';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { BotIdentityApp } from '@torchlink/views';
import { describe, expect, it } from 'vitest';

async function setup() {
  const fixture = new MockDataAdapter('normal_daily');
  const session: SessionUser = {
    ...await fixture.getSessionMe(),
    tenant_id: 'sample',
    principal_id: 'one',
    role:'manager',
    auth_mode:'httponly_cookie',
    roles:['manager'],
    active_bot_epoch:1,
    authorized_project_ids:['project'],
  };
  const bots = (await fixture.listBots()).filter(b=>b.status==='active').slice(0,2).map(b=>({
    ...b, mcpGatewayCredential:{ ...b.mcpGatewayCredential, status:'active' as const },
  }));
  const etag = '"' + 'a'.repeat(64) + '"';
  const calls: {path:string; init:RequestInit}[] = [];
  let delayed: Promise<Response> | undefined;
  const result = (enabled:boolean, lastStatus:number|null=null) => Response.json({
    enabled, masked:enabled?'********':null, lastStatus,
    lastErrorCategory:lastStatus && lastStatus>=400?'http':null,
  }, { headers:{ ETag:etag } });
  const adapter = new HttpDataAdapter({
    fetchImpl: async (url,init={}) => {
      const path = String(url);
      if (path.endsWith('/session/me')) return Response.json({ ...session, csrfToken:'example' });
      calls.push({path,init});
      if (init.method==='POST') return delayed ?? result(true,503);
      return result(init.method==='PUT');
    },
  });
  await adapter.getSessionMe();
  adapter.listBots = async () => bots as Awaited<ReturnType<typeof adapter.listBots>>;
  adapter.getEnterpriseProfile = fixture.getEnterpriseProfile.bind(fixture);
  const view = (who=session, source=adapter) => (
    <HostContext.Provider value={{
      session:who,adapter:source,hostKind:'standalone',controlPlaneHealth:{status:'online'},
    } as unknown as HostContextValue}>
      <BotIdentityApp/>
    </HostContext.Provider>
  );
  return { view, bots, calls, session, etag, result, defer:(p:Promise<Response>)=>{delayed=p;} };
}

const field = () => screen.getByLabelText('收信提醒地址') as HTMLInputElement;
const sentinel = 'https://hooks.example.test/events/test?proof=sample';

describe('selected Bot notification card',()=>{
  it('uses conditional same-origin writes, clears plaintext and distinguishes target failure from control success',async()=>{
    const {view,bots,calls,etag}=await setup();
    const ui=render(view());
    await screen.findByText('未配置', {exact:false});
    expect(screen.getAllByText('收信提醒')).toHaveLength(1);
    expect(calls).toHaveLength(1);
    expect(calls[0].path).toContain('/bots/'+bots[0].id+'/inbound-webhook');
    expect(screen.getByTestId('advanced-security-toggle')).toHaveAttribute('aria-expanded','false');
    expect(field()).toHaveAttribute('type','password');
    expect(field()).toHaveAttribute('autocomplete','off');
    const start = performance.now();
    fireEvent.change(field(), {target:{value:sentinel}});
    fireEvent.click(screen.getByText('保存并启用'));
    expect(field().value).toBe('');
    await waitFor(()=>expect(screen.getByText('测试')).toBeEnabled());
    fireEvent.click(screen.getByText('测试'));
    await screen.findByText(/测试失败/);
    expect(performance.now()-start).toBeLessThan(10000);
    expect(screen.getByText('目标 HTTP 503')).toBeVisible();
    expect(calls[1].init.body).toBe(JSON.stringify({url:sentinel}));
    expect(calls[2].init.body).toBeUndefined();
    expect(calls[2].path.endsWith('/test')).toBe(true);
    for(const {path,init} of calls.slice(1)) {
      expect(path).not.toContain(sentinel);
      expect(init).toMatchObject({cache:'no-store',credentials:'same-origin',mode:'same-origin',redirect:'error'});
      const headers=new Headers(init.headers);
      expect(headers.get('If-Match')).toBe(etag);
      expect(headers.get('X-CSRF-Token')).toBe('example');
    }
    fireEvent.click(screen.getByText('停用'));
    await waitFor(()=>expect(screen.getByText('清除')).toBeEnabled());
    fireEvent.click(screen.getByText('清除'));
    await waitFor(()=>expect(field()).toBeEnabled());
    expect(calls.slice(-2).map(c=>c.init.method)).toEqual(['PATCH','DELETE']);
    for (const value of [ui.container.innerHTML, JSON.stringify(localStorage), JSON.stringify(sessionStorage),
      JSON.stringify(history.state), location.href]) expect(value).not.toContain(sentinel);
  });

  it('ignores a late test on selection change and clears input when the session changes or the page leaves',async()=>{
    const {view,bots,session,calls,result,defer}=await setup();
    const ui=render(view());
    await waitFor(()=>expect(field()).toBeEnabled());
    fireEvent.change(field(),{target:{value:sentinel}});
    fireEvent.click(screen.getByText('保存并启用'));
    await waitFor(()=>expect(screen.getByText('测试')).toBeEnabled());
    let finish!: (r:Response)=>void;
    defer(new Promise(resolve=>{finish=resolve;}));
    fireEvent.click(screen.getByText('测试'));
    const old=field();
    fireEvent.click(screen.getByRole('button',{name:new RegExp(bots[1].name)}));
    await waitFor(()=>expect(field()).toBeEnabled());
    expect(old.value).toBe('');
    expect(calls[2].init.signal?.aborted).toBe(true);
    await act(async()=>finish(result(true,204)));
    expect(screen.queryByText('目标 HTTP 204')).toBeNull();
    fireEvent.change(field(),{target:{value:sentinel}});
    ui.rerender(view({...session,principal_id:'two'}));
    expect(field().value).toBe('');
    await waitFor(()=>expect(field()).toBeEnabled());
    fireEvent.change(field(),{target:{value:sentinel}});
    fireEvent(window,new Event('pagehide'));
    expect(field().value).toBe('');
    const detached=field();
    fireEvent.change(detached,{target:{value:sentinel}});
    ui.unmount();
    expect(detached.value).toBe('');
  });

  it('disables delivery for expired credentials and retains stop and clear', async () => {
    const {view,bots,calls} = await setup();
    Object.assign(bots[0].mcpGatewayCredential,{expiresAt:new Date(0).toISOString()});
    render(view());
    await screen.findByText(/独立凭据可能已过期/);
    await waitFor(()=>expect(screen.getByText('停用')).toBeEnabled());
    expect(field()).toBeDisabled();
    expect(screen.getByText('保存并启用')).toBeDisabled();
    expect(screen.getByText('测试')).toBeDisabled();
    fireEvent.click(screen.getByText('停用'));
    await waitFor(()=>expect(screen.getByText('清除')).toBeEnabled());
    fireEvent.click(screen.getByText('清除'));
    await waitFor(()=>expect(screen.getByText('停用')).toBeEnabled());
    expect(calls.map(c=>c.init.method)).toEqual(['GET','PATCH','DELETE']);
  });

  it('drops a stale view after a server binding rejection and refreshes explicitly', async () => {
    const {view,calls,defer} = await setup();
    render(view());
    await waitFor(()=>expect(field()).toBeEnabled());
    fireEvent.change(field(),{target:{value:sentinel}});
    fireEvent.click(screen.getByText('保存并启用'));
    await waitFor(()=>expect(screen.getByText('测试')).toBeEnabled());
    defer(Promise.resolve(new Response(null,{status:409})));
    fireEvent.click(screen.getByText('测试'));
    await screen.findByText(/请核对启用状态和独立凭据/);
    expect(screen.queryByText(/\*{8}/)).toBeNull();
    expect(field()).toBeDisabled();
    const refresh = screen.getAllByText('刷新').find(x=>x.closest('section')?.contains(field()));
    if (!refresh) throw Error('refresh missing');
    fireEvent.click(refresh);
    await waitFor(()=>expect(screen.getByText('清除')).toBeEnabled());
    expect(calls.at(-1)?.init.method).toBe('GET');
    expect(field().value).toBe('');
  });

  it('never queries from unsupported, cross-origin, assertion or unprivileged sessions',async()=>{
    const {view,session,calls}=await setup();
    for (const who of [
      {...session,role:'operator' as const}, {...session,roles:['ops_admin']},
      {...session,auth_mode:'host_assertion' as const},
    ]) {
      const ui=render(view(who));
      await screen.findByTestId('advanced-security-toggle');
      expect(screen.queryByText('收信提醒')).toBeNull();
      ui.unmount();
    }
    expect(calls).toHaveLength(0);
    expect(new HttpDataAdapter({baseUrl:'https://outside.example.test/api/v1'}).inboundWebhook).toBeUndefined();
    expect(new MockDataAdapter('normal_daily')).not.toHaveProperty('inboundWebhook');
  });
});
