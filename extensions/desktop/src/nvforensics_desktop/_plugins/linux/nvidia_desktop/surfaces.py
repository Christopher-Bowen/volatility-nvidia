"""Candidate texture descriptors in captured allocation streams; no image decoding."""
import json
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from nvforensics_desktop.inventory import run
from nvforensics_desktop.cli import OPTIONS

class Inventory(interfaces.plugins.PluginInterface):
    """Inventory supported descriptors without claiming window identity or activity."""
    _version = (0, 1, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [requirements.StringRequirement(name='map_file', description='core GpuMemoryMap 1.0.0 JSON or gzip'),
                requirements.StringRequirement(name='manifest', description='map-bound acquisition manifest', optional=True),
                requirements.StringRequirement(name='gpu_data', description='map-bound PCI-labelled GPU registry', optional=True),
                requirements.StringRequirement(name='ram', description='same-capture RAM; optional SYS descriptor pools', optional=True),
                *[requirements.IntRequirement(name=k, description=k.replace('_',' '), optional=True, default=v) for k,v in OPTIONS.items()]]

    def run(self):
        result = run(self.config['map_file'], manifest=self.config.get('manifest'), gpu_data=self.config.get('gpu_data'),
                     ram=self.config.get('ram'), **{k:self.config[k] for k in OPTIONS})
        with self.open('nvidia_desktop_surface_inventory.json') as f:
            f.write((json.dumps(result, sort_keys=True, indent=2, allow_nan=False)+'\n').encode())
        def rows():
            for c in result['candidates']:
                d = c['descriptor']
                yield 0, (c['id'], c['pool_id'], ','.join(c['source_client_handles']), c['source_aperture'],
                          d['gpu_va'], d['width'], d['height'], d['format'], d['layout'],
                          c['target']['status'], len(c['target']['routes']))
        return renderers.TreeGrid([(n,t) for n,t in [('Descriptor',str),('Pool',str),('ReferencingClients',str),
            ('DescriptorAperture',str),('GPUVA',str),('Width',int),('Height',int),('Format',str),('Layout',str),
            ('TargetStatus',str),('Routes',int)]], rows())


class Decode(interfaces.plugins.PluginInterface):
    """Decode uncompressed mapped inventory targets; window attribution is not attempted."""
    _version = (0, 2, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls):
        from nvforensics_desktop.decode import OPTIONS as decode_options
        return [requirements.StringRequirement(name='inventory_file',description='saved surface inventory JSON'),
                requirements.StringRequirement(name='map_file',description='exact core source map'),
                requirements.StringRequirement(name='decode_dir',description='new directory for raw bytes, PNGs and report'),
                requirements.StringRequirement(name='nvidia_profile',description='exact external driver profile used for the map',optional=True),
                requirements.StringRequirement(name='manifest',description='map-bound acquisition manifest',optional=True),
                requirements.StringRequirement(name='gpu_data',description='map-bound GPU registry',optional=True),
                requirements.StringRequirement(name='ram',description='same captured RAM for SYS headers',optional=True),
                *[requirements.IntRequirement(name=k,description=k.replace('_',' '),optional=True,default=v) for k,v in decode_options.items()]]

    def run(self):
        from nvforensics_desktop.decode import run as decode_run, OPTIONS as decode_options
        result=decode_run(self.config['inventory_file'],self.config['map_file'],self.config['decode_dir'],
                          manifest=self.config.get('manifest'),gpu_data=self.config.get('gpu_data'),ram=self.config.get('ram'),
                          nvidia_profile=self.config.get('nvidia_profile'),
                          **{k:self.config[k] for k in decode_options})
        def rows():
            for r in result['surfaces']:
                d=r['interpretation']
                yield 0,(r['target_group_id'],d['width'],d['height'],d['format'],r['status'],r.get('reason') or '',r.get('png_file',''))
        return renderers.TreeGrid([('Target',str),('Width',int),('Height',int),('Format',str),('Status',str),('Reason',str),('PNG',str)],rows())
