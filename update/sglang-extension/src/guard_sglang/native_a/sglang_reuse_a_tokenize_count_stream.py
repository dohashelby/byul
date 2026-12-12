"""Bounded native count response projection, without decoding token values.

The fixed native API emits three ASCII keys and a flat unsigned integer token
array for these single-input specimens. Token integers are lexically skipped,
not constructed, retained or exported. Only original byte hash/length, token
element count and the two native count scalars survive. No HTTP is performed.
"""
from dataclasses import dataclass
import hashlib


@dataclass(frozen=True)
class SglangReuseATokenizeCountProjection:
    response_body_sha256:str
    response_body_bytes:int
    count:int
    max_model_len:int
    token_count:int
    token_values_decoded:bool=False
    response_body_retained:bool=False


class _Reader:
    def __init__(self,chunks):
        self.chunks=iter(chunks);self.chunk=b'';self.index=0;self.total=0;self.parts=0;self.hash=hashlib.sha256()

    def peek(self):
        while self.index==len(self.chunk):
            try:chunk=next(self.chunks)
            except StopIteration:return None
            self.parts+=1
            if type(chunk) is not bytes or len(chunk)>65536 or self.parts>8192:raise ValueError()
            self.total+=len(chunk)
            if self.total>4*1024**2:raise ValueError()
            self.hash.update(chunk);self.chunk=chunk;self.index=0
        return self.chunk[self.index]

    def take(self,expected=None):
        value=self.peek()
        if value is None or expected is not None and value!=expected:raise ValueError()
        self.index+=1;return value

    def space(self):
        while self.peek() in (9,10,13,32):self.take()


def _key(reader):
    reader.take(34);value=[]
    while reader.peek()!=34:
        c=reader.take()
        if not (97<=c<=122 or c==95) or len(value)>=32:raise ValueError()
        value.append(c)
    reader.take(34)
    return bytes(value).decode('ascii')


def _digits(reader,*,construct):
    negative=False
    if construct and reader.peek()==45:reader.take();negative=True
    first=reader.take()
    if not 48<=first<=57:raise ValueError()
    length=1;value=first-48 if construct else None
    while reader.peek() is not None and 48<=reader.peek()<=57:
        if first==48 or length>=20:raise ValueError()
        digit=reader.take();length+=1
        if construct:value=value*10+digit-48
    return -value if negative else value


def _tokens(reader):
    reader.take(91);reader.space();count=0
    if reader.peek()==93:reader.take();return count
    while True:
        _digits(reader,construct=False);count+=1
        if count>262144:raise ValueError()
        reader.space();delimiter=reader.take()
        if delimiter==93:return count
        if delimiter!=44:raise ValueError()
        reader.space()


def project_tokenize_count(chunks):
    """Consume approved response chunks <=64KiB, discard each after parsing.

    The digest covers the exact complete logical HTTP body, including skipped
    token bytes and whitespace. This projection does not authenticate a target,
    transport or selected tokenizer; the caller separately qualifies its source.
    """
    try:
        reader=_Reader(chunks);reader.space();reader.take(123);values={}
        while True:
            reader.space();name=_key(reader)
            if name not in {'tokens','count','max_model_len'} or name in values:raise ValueError()
            reader.space();reader.take(58);reader.space()
            values[name]=_tokens(reader) if name=='tokens' else _digits(reader,construct=True)
            reader.space();delimiter=reader.take()
            if delimiter==125:break
            if delimiter!=44:raise ValueError()
        reader.space()
        if (reader.peek() is not None or set(values)!={'tokens','count','max_model_len'}
                or not 0<values['count']<=262144 or values['tokens']!=values['count']
                or not 1<values['max_model_len']<2**31):raise ValueError()
        return SglangReuseATokenizeCountProjection(reader.hash.hexdigest(),reader.total,values['count'],
            values['max_model_len'],values['tokens'])
    except Exception:
        raise ValueError('SGLANG_TEMPLATE_COUNT_STREAM_INVALID') from None
