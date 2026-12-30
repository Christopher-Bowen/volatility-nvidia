"""Exact GGUF reference matching within inventoried framebuffer allocations."""
import json
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from nvforensics_ai.matching import run_matching


class Reference(interfaces.plugins.PluginInterface):
    """Report complete GGUF tensor byte matches with their core allocation links."""
    _version = (0, 4, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [requirements.StringRequirement(name='map_file', description='core 1.0.0 map'),
                requirements.StringRequirement(name='gguf', description='read-only GGUF reference'),
                requirements.StringRequirement(name='vram_manifest', description='map-bound capture manifest', optional=True),
                requirements.StringRequirement(name='gpu_data', description='map-bound PCI registry', optional=True),
                requirements.IntRequirement(name='max_read_bytes', description='capture read budget', optional=True, default=32 << 30),
                requirements.IntRequirement(name='max_map_items', description='map value budget', optional=True, default=1_000_000),
                requirements.IntRequirement(name='max_candidates', description='candidate budget', optional=True, default=10_000)]

    def run(self):
        result = run_matching(self.config['map_file'], self.config['gguf'],
                              manifest=self.config.get('vram_manifest'), gpu_data=self.config.get('gpu_data'),
                              max_read_bytes=self.config['max_read_bytes'], max_candidates=self.config['max_candidates'], max_map_items=self.config['max_map_items'])
        with self.open('nvidia_ai_reference.json') as f:
            f.write((json.dumps(result, indent=2, sort_keys=True, allow_nan=False)+'\n').encode())
        rows = ((0, (c['h_client'], str(c['pid']), c['process'], c['full_tensor_matches'], c['matched_reference_bytes']))
                for c in result['clients'])
        return renderers.TreeGrid([('Client', str), ('PID', str), ('Process', str),
                                   ('FullTensorMatches', int), ('MatchedReferenceBytes', int)], rows)
