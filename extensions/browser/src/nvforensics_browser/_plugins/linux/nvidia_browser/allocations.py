"""Browser allocation recovery over existing bound core maps."""
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements as req
from nvforensics_browser import inventory, extract, objects

class Inventory(interfaces.plugins.PluginInterface):
    _version=(0,1,0)
    _required_framework_version=(2,0,0)
    mode="inventory"

    @classmethod
    def get_requirements(cls):
        limits=extract.OPTIONS if cls.mode=="extract" else inventory.OPTIONS
        rows=[req.StringRequirement(name=k,description=k.replace("_"," ")) for k in ("map_file","output_dir","ram","kernel_isf")]
        rows += [req.StringRequirement(name=k,description=k,optional=True) for k in ("manifest","gpu_data")]
        rows += [req.IntRequirement(name=k,description=k,optional=True,default=v) for k,v in limits.items()]
        if cls.mode=="extract":
            rows += [req.StringRequirement(name="inventory_file",description="browser inventory"),
                     req.StringRequirement(name="surfaces",description="same-map desktop surface inventory",optional=True),
                     req.StringRequirement(name="nvidia_profile",description="driver profile for optional surface decoding",optional=True),
                     req.ListRequirement(name="pids",description="explicit captured resource-holder PIDs",element_type=int,optional=True)]
        return rows

    def run(self):
        limits=extract.OPTIONS if self.mode=="extract" else inventory.OPTIONS
        args={k:self.config[k] for k in limits}
        args.update({k:self.config.get(k) for k in ("ram","kernel_isf","manifest","gpu_data")})
        if self.mode=="extract":
            r=extract.run(self.config["inventory_file"],self.config["map_file"],self.config["output_dir"],
                          pids=self.config.get("pids") or None,surfaces=self.config.get("surfaces"),nvidia_profile=self.config.get("nvidia_profile"),**args)
        else:
            module=inventory if self.mode=="inventory" else objects
            r=module.run(self.config["map_file"],self.config["output_dir"],**args)
        return renderers.TreeGrid([("Metric",str),("Value",str)],((0,(k,str(v))) for k,v in sorted(r["summary"].items())))

class Extract(Inventory):mode="extract"
class Objects(Inventory):mode="objects"
