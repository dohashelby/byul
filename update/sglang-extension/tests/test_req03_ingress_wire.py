import asyncio

from guard_sglang.req03_ingress_wire import relay


def test_private_ingress_preserves_the_gateway_exchange():
    async def run():
        seen=[]
        request=b'GET /api/status HTTP/1.1\r\nHost: private\r\nAuthorization: Bearer example-test\r\n\r\n'
        original=b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'

        async def gateway(reader,writer):
            seen.append(await reader.readuntil(b'\r\n\r\n'))
            writer.write(original)
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        async with await asyncio.start_server(gateway,'127.0.0.1',0) as upstream:
            port=upstream.sockets[0].getsockname()[1]
            async with await asyncio.start_server(relay(port),'127.0.0.1',0) as ingress:
                reader,writer=await asyncio.open_connection('127.0.0.1',ingress.sockets[0].getsockname()[1])
                try:
                    writer.write(request)
                    await writer.drain()
                    assert await asyncio.wait_for(reader.read(),3)==original
                    assert seen==[request]
                finally:
                    writer.close()
                    await writer.wait_closed()

    asyncio.run(run())
