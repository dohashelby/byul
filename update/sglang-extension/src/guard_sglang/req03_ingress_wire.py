"""Dedicated Pod ingress to the exact loopback-only REQ-03 Gateway listener."""

import asyncio


async def _copy(reader,writer):
    remaining=8*1024*1024
    while remaining>=0:
        chunk=await reader.read(min(65536,remaining+1))
        if not chunk:
            writer.write_eof()
            return
        remaining-=len(chunk)
        if remaining<0:
            raise ValueError('REQ03_PRIVATE_INGRESS_BODY_BOUND')
        writer.write(chunk)
        await writer.drain()


def relay(upstream_port=8080):
    limits=asyncio.Semaphore(4)

    async def stream(reader,writer):
        upstream=None
        try:
            async with asyncio.timeout(45),limits:
                r,upstream=await asyncio.open_connection('127.0.0.1',upstream_port)
                async with asyncio.TaskGroup() as pair:
                    pair.create_task(_copy(reader,upstream))
                    pair.create_task(_copy(r,writer))
        except (OSError,ValueError,TimeoutError,ExceptionGroup):
            pass
        finally:
            writer.close()
            if upstream is not None:
                upstream.close()

    return stream


async def main():
    async with await asyncio.start_server(relay(),'0.0.0.0',9080,backlog=8) as server:
        await server.serve_forever()


if __name__=='__main__':
    asyncio.run(main())
