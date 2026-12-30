"""Pure metadata-driven 8-bit planar video conversion.

Callers must first establish a captured typed owner, plane provenance and full
coverage. This converter supplies no ownership and is not a recovery recognizer.
Unknown color information returns raw planes without an RGB interpretation.
"""
import numpy as np
from .common import fail


def convert(planes, metadata, *, max_pixels=16_777_216):
    fmt=metadata.get("format");w=metadata.get("coded_width");h=metadata.get("coded_height")
    if fmt not in ("NV12","I420"): fail("VIDEO_FORMAT","only 8-bit NV12/I420 supported")
    if any(type(x) is not int or x<=0 for x in (w,h,max_pixels)) or w*h>max_pixels:
        fail("VIDEO_BUDGET","invalid dimensions or pixel budget")
    specs=metadata.get("planes")
    dims=[(w,h),((w+1)//2,(h+1)//2)] if fmt=="NV12" else [(w,h),((w+1)//2,(h+1)//2),((w+1)//2,(h+1)//2)]
    if not isinstance(specs,list) or len(specs)!=len(dims) or len(planes)!=len(dims):
        fail("VIDEO_PLANES","plane cardinality")
    decoded=[]
    for i,((width,height),spec,data) in enumerate(zip(dims,specs,planes)):
        row_bytes=width*(2 if fmt=="NV12" and i==1 else 1)
        stride=spec.get("stride");offset=spec.get("offset")
        if type(stride) is not int or type(offset) is not int or stride<row_bytes or offset<0:
            fail("VIDEO_LAYOUT","invalid plane stride/offset")
        end=offset+(height-1)*stride+row_bytes
        if end>len(data):fail("VIDEO_COVERAGE","incomplete plane")
        decoded.append(np.ndarray((height,row_bytes),dtype=np.uint8,buffer=data,offset=offset,strides=(stride,1)))
    crop=metadata.get("visible_rect")
    if not isinstance(crop,list) or len(crop)!=4 or any(type(x) is not int for x in crop):fail("VIDEO_CROP","explicit visible rectangle required")
    x,y,cw,ch=crop
    if x<0 or y<0 or cw<=0 or ch<=0 or x+cw>w or y+ch>h:fail("VIDEO_CROP","rectangle outside coded frame")
    matrix=metadata.get("matrix");range_=metadata.get("range");siting=metadata.get("chroma_siting")
    if matrix not in ("BT601","BT709") or range_ not in ("limited","full") or siting!="top_left":
        return dict(status="raw_planes_only",reason="unsupported_or_missing_color_metadata",rgba=None)
    # Chroma is expanded by sample replication; no claim of the original GPU
    # sampler, shader pipeline, transfer/display management or final screen pixels.
    Y=decoded[0].astype(np.float32)
    U,V=(decoded[1][:,0::2],decoded[1][:,1::2]) if fmt=="NV12" else decoded[1:]
    U=U.repeat(2,0).repeat(2,1)[:h,:w].astype(np.float32)-128
    V=V.repeat(2,0).repeat(2,1)[:h,:w].astype(np.float32)-128
    if range_=="limited":Y=(Y-16)*(255/219);U*=255/224;V*=255/224
    kr,kb=(0.299,0.114) if matrix=="BT601" else (0.2126,0.0722)
    kg=1-kr-kb
    rgb=np.stack((Y+2*(1-kr)*V,Y-2*kb*(1-kb)/kg*U-2*kr*(1-kr)/kg*V,Y+2*(1-kb)*U),axis=-1)
    rgb=np.clip(np.rint(rgb[y:y+ch,x:x+cw]),0,255).astype(np.uint8)
    out=np.empty((ch,cw,4),np.uint8);out[:,:,:3]=rgb;out[:,:,3]=255
    return dict(status="decoded_metadata_interpretation",rgba=out.tobytes(),width=cw,height=ch,
                interpretation="sample-replicated chroma; no shader/display color management")
