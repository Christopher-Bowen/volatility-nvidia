"""Build-pinned GGML RAM objects joined to inventoried GPU allocations."""
import json
from volatility3.framework import interfaces,renderers
from volatility3.framework.configuration import requirements
from nvforensics_ai.ggml_recognize import run_recognition


class Ggml(interfaces.plugins.PluginInterface):
    """Walk captured GGML context arenas and resolve tensor device pointers."""
    _version=(0,4,0)
    _required_framework_version=(2,0,0)

    @classmethod
    def get_requirements(cls):
        return [requirements.StringRequirement(name='map_file',description='core 1.0.0 map'),
            requirements.StringRequirement(name='ram',description='explicit original map-bound LiME RAM'),
            requirements.StringRequirement(name='kernel_isf',description='map-bound Linux kernel ISF'),
            requirements.StringRequirement(name='vram_manifest',description='map-bound VRAM manifest',optional=True),
            requirements.StringRequirement(name='gpu_data',description='map-bound GPU registry',optional=True),
            requirements.StringRequirement(name='profile',description='explicit GGML profile JSON; otherwise shipped profiles',optional=True),
            requirements.IntRequirement(name='max_map_items',description='map value budget',optional=True,default=1_000_000),
            requirements.IntRequirement(name='max_scan_bytes',description='anonymous scan byte bound per process',optional=True,default=512<<20),
            requirements.IntRequirement(name='max_ram_bytes',description='RAM read byte bound per process',optional=True,default=1<<30)]

    def run(self):
        c=self.config
        result=run_recognition(c['map_file'],c['ram'],c['kernel_isf'],manifest=c.get('vram_manifest'),gpu_data=c.get('gpu_data'),
            profile_paths=[c['profile']] if c.get('profile') else None,max_map_items=c['max_map_items'],max_scan_bytes=c['max_scan_bytes'],max_ram_bytes=c['max_ram_bytes'])
        with self.open('nvidia_ai_ggml.json') as f:f.write((json.dumps(result,indent=2,sort_keys=True,allow_nan=False)+'\n').encode())
        def rows():
            for process in result['processes']:
                if not process['tensors']:yield (0,(process['pid'],process.get('name',''),'', '', '',0,process['status']))
                for t in process['tensors']:
                    yield (0,(process['pid'],process.get('name',''),t['va'],t['name'],t['type'],t['bytes'],t['gpu']['status']))
        return renderers.TreeGrid([('PID',int),('Process',str),('TensorVA',str),('TensorName',str),('Type',str),('Bytes',int),('Status',str)],rows())
