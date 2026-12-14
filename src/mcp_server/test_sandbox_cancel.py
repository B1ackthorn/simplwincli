import pytest
import socket
import asyncio
import threading

from fastmcp import FastMCP
from mcp import types
from mcp_server.access.binding import install
from mcp_server.access.service import AccessConfig
from simplwin_controller.site_profile import SiteProfile
from mcp_server.test_access_sandbox import _run_uds_server, _uds_client


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="needs Unix domain sockets")
def test_protocol_cancel_keeps_running_sync_build_exclusive(tmp_path, socket_dir):
    entered, release, exited = threading.Event(), threading.Event(), threading.Event()
    app = FastMCP('protocol-cancel-acceptance')

    @app.tool(name='resolve_project')
    def build() -> str:
        entered.set()
        try:
            assert release.wait(15)
            return 'complete'
        finally:
            exited.set()

    service = install(app, AccessConfig(tmp_path/'grants.json', 'simplwin-mcp',
        tmp_path/'audit.jsonl', 1, sandbox_corpus=('*',), sandbox_profile=SiteProfile(mcp_authorization='Bearer Demo')))
    path = str(socket_dir/'mcp.sock')
    ready, stop = threading.Event(), threading.Event()
    thread = threading.Thread(target=_run_uds_server, args=(app,service,path,ready,stop),daemon=True)
    thread.start()
    assert ready.wait(10)

    async def scenario():
        async with _uds_client(path, {'Authorization':'Bearer Demo'}) as first, \
                   _uds_client(path, {'Authorization':'Bearer Demo'}) as second:
            request_id = first.session._request_id
            running = asyncio.create_task(first.call_tool_mcp('resolve_project', {}))
            assert await asyncio.to_thread(entered.wait, 5)
            await first.session.send_notification(types.ClientNotification(types.CancelledNotification(
                params=types.CancelledNotificationParams(requestId=request_id,reason='acceptance'))))
            try:
                await asyncio.wait_for(running, 5)
            except Exception as error:
                assert 'cancel' in str(error).lower(), repr(error)
            else:
                raise AssertionError('server did not acknowledge cancellation')
            assert not exited.is_set()
            refused = await second.call_tool_mcp('resolve_project', {})
            assert refused.isError and 'MCPA-SANDBOX-BUSY' in refused.content[0].text
            release.set()
            assert await asyncio.to_thread(exited.wait, 5)
            for _ in range(50):
                if not service._sandbox_build_lock.locked():
                    break
                await asyncio.sleep(.02)
            accepted = await second.call_tool_mcp('resolve_project', {})
            assert not accepted.isError

    try:
        asyncio.run(scenario())
    finally:
        release.set()
        stop.set()
        thread.join(10)
        assert not thread.is_alive()
