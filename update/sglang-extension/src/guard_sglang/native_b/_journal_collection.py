"""Internal fixed stdlib reader assembly; callers validate package assets/config."""
import base64
from guard.models import sha256_hex


def fixed_journal_reader(config_raw, config_sha256, *, base_source, helper_source, schema):
    reader = 'import base64,hashlib,json,types\n'
    for name, source in [('base', base_source), ('helper', helper_source)]:
        encoded = base64.b64encode(source).decode('ascii')
        reader += (f'{name}_source=base64.b64decode({encoded!r},validate=True)\n'
            f'assert hashlib.sha256({name}_source).hexdigest()=={sha256_hex(source)!r}\n'
            f'{name}=types.ModuleType("_guard_sglang_collection_{name}")\n'
            f'{name}.__file__="<guard_sglang_collection_{name}>"\n'
            f'exec(compile({name}_source,{name}.__file__,"exec",dont_inherit=True,optimize=0),vars({name}))\n')
    reader += (f'config=json.loads({config_raw.decode("utf8")!r})\n'
        'packet=helper.collect_profile_journal(directory=config["directory"],expected_context=config["expected_context"],base_module=base,base_source=base_source)\n'
        'original=packet.pop("raw")\n'
        f'value={{"schema":{schema!r},"config_sha256":{config_sha256!r},"journal_b64":base64.b64encode(original).decode("ascii"),"collector_packet":packet}}\n'
        'print(json.dumps(value,sort_keys=True,separators=(",",":")))\n')
    return reader
