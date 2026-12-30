"""Layer-zero token recovery and supplied-sequence replay are separate plugins."""
import json
from volatility3.framework import interfaces,renderers
from volatility3.framework.configuration import requirements
from nvforensics_ai import __version__
from nvforensics_ai.kv_inputs import Inputs,report
from nvforensics_ai.kv_invert import recover
from nvforensics_ai.kv_replay import replay
from nvforensics_ai.kv_membership import classify_recovery


def common():
    return [requirements.StringRequirement(name=n,description=d) for n,d in [
        ('map_file','core 1.0 map'),('ggml_report','completed GGML inventory'),('matches','completed exact GGUF matches'),
        ('gguf','explicit model reference'),('ram','original bound RAM'),('kernel_isf','bound Linux kernel ISF')]]+[
        requirements.StringRequirement(name='gpu_data',description='bound GPU registry',optional=True),
        requirements.StringRequirement(name='vram_manifest',description='bound VRAM manifest',optional=True),
        requirements.StringRequirement(name='profile',description='explicit runtime profile',optional=True),
        requirements.StringRequirement(name='owner_profile',description='explicit pinned C++ ownership profile',optional=True),
        requirements.IntRequirement(name='pid',description='one recognized captured process',optional=True),
        requirements.IntRequirement(name='max_map_items',description='map value budget',optional=True,default=2_000_000),
        requirements.StringRequirement(name='max_relative_error',description='experimental numerical error bound',optional=True,default='0.05')]


def inputs(c, membership=False):
    return Inputs(c['map_file'],c['ggml_report'],c['matches'],c['gguf'],c['ram'],c['kernel_isf'],
        manifest=c.get('vram_manifest'),gpu_data=c.get('gpu_data'),pid=c.get('pid'),
        profile_paths=[c['profile']] if c.get('profile') else None,max_map_items=c['max_map_items'],require_membership=membership,owner_profile_paths=[c['owner_profile']] if c.get('owner_profile') else None)


class Recover(interfaces.plugins.PluginInterface):
    """Blind inversion with independently read runtime sequence membership."""
    _version=(0,5,0);_required_framework_version=(2,0,0)
    @classmethod
    def get_requirements(cls):
        return common()+[requirements.IntRequirement(name='position_limit',description='exclusive RoPE position bound; default GGUF context',optional=True),
            requirements.StringRequirement(name='min_relative_margin',description='experimental numerical margin bound',optional=True,default='0.02'),
            requirements.IntRequirement(name='vocab_block_rows',description='streamed vocabulary block rows',optional=True,default=512),
            requirements.IntRequirement(name='max_work',description='projection/search scalar-product bound',optional=True,default=2_000_000_000_000)]
    def run(self):
        c=self.config
        with inputs(c, membership=True) as x:
            r=recover(x.model,x.k,x.v,position_limit=c['position_limit'] if c.get('position_limit') is not None else x.model.context_length,
                max_error=float(c['max_relative_error']),min_margin=float(c['min_relative_margin']),block_rows=c['vocab_block_rows'],max_work=c['max_work'])
            r=classify_recovery(r,x.membership,x.model)
            x.unchanged();r.update(producer=dict(version=__version__),inputs=x.provenance)
        with self.open('nvidia_ai_kv_recovery.json') as f:f.write((json.dumps(r,sort_keys=True,indent=2,allow_nan=False)+'\n').encode())
        return renderers.TreeGrid([('Cell',int),('Token',int),('Position',int),('Status',str)],
            ((0,(a['cell'],a['token_id'] if a['token_id'] is not None else -1,a['position'] if a['position'] is not None else -1,a['status'])) for a in r['cells']))


class Replay(interfaces.plugins.PluginInterface):
    """Supplied-sequence consistency; no recovered-token count or token search."""
    _version=(0,5,0);_required_framework_version=(2,0,0)
    @classmethod
    def get_requirements(cls):return common()+[requirements.StringRequirement(name='sequence',description='JSON sequence of cell/token_id/position records')]
    def run(self):
        c=self.config;doc,source=report(c['sequence'],4<<20)
        if set(doc)!={'sequence'}:raise ValueError('KV_REPLAY: expected sequence-only object')
        with inputs(c) as x:
            r=replay(x.model,x.k,x.v,doc['sequence'],max_error=float(c['max_relative_error']))
            x.unchanged();r.update(producer=dict(version=__version__),inputs=x.provenance,supplied_sequence=source)
        with self.open('nvidia_ai_kv_replay.json') as f:f.write((json.dumps(r,sort_keys=True,indent=2,allow_nan=False)+'\n').encode())
        return renderers.TreeGrid([('Cell',int),('SuppliedToken',int),('SuppliedPosition',int),('Consistency',str)],
            ((0,(a['cell'],a['token_id'],a['position'],a['status'])) for a in r['comparisons']))


class Membership(interfaces.plugins.PluginInterface):
    """Model/cache owner and full sequence metadata; no token search or replay."""
    _version=(0,5,0);_required_framework_version=(2,0,0)
    @classmethod
    def get_requirements(cls):return common()
    def run(self):
        with inputs(self.config, membership=True) as x:
            r=dict(x.membership,producer=dict(version=__version__),inputs=x.provenance);x.unchanged()
        with self.open('nvidia_ai_kv_membership.json') as f:f.write((json.dumps(r,sort_keys=True,indent=2,allow_nan=False)+'\n').encode())
        return renderers.TreeGrid([('Cell',int),('Used',bool),('Position',int),('SequenceIDs',str)],
            ((0,(a['cell'],a['used'],a['position'],','.join(map(str,a['sequence_ids'])))) for a in r['cells']))
