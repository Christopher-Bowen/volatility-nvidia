"""Walk Resource Manager clients and their resources in an offline image.

The reader follows RsClient.resourceMap.real.base.pRoot and RmClientList.real.base.pHead
using the selected driver profile. Memory records include allocation requests,
descriptors and physical and IOMMU runs. The walk records early zero entries,
zero pageArrayGranularity and reads that exceed the recorded PageCount.

The walker takes the driver tag's tables (RmTables): the apertures it branches on, the contiguous
flag and the largest descriptor memdescCreate allocates; no 570 literal is assumed. The pteArray walk is bounded as
the tag's table says (pte_array_bound): by the descriptor's own pageArraySize where RM keeps one (570.133.07 on;
mem_desc.c:3096-3100), else by its current PageCount, with entry 0 only when PHYSICALLY_CONTIGUOUS is set — the
bound memdescCreate allocated, derived where it is not stored (515-565;
anomaly RM_PTE_BOUND_FROM_PAGECOUNT). The IOVA walk is bounded by the PageCount that sized iovaArray (io_vaspace.c).
Both walks report past_array when a request exceeds the bound. The legacy v17 CSV
view applies a separate limit of 2**18 entries.
"""
from __future__ import annotations

import collections
from typing import Callable

from ..addr import canon, is_kernel
from ..anomalies import code_of, coded
from ..rm.walk import (NO_PTEARRAY, ClientRec, MemInfo, PastArray, RefRow, Unreadable, WalkStats)
from .nvoc import Nvoc


class RmWalker:
    def __init__(self, r, comms: Callable[[], dict[int, str]] | None, base: int, *, tables,
                 verify_parent: bool = True):
        """r: nvforensics.vol.reader.Reader over the kernel layer (bytes and the nvidia layouts); comms: tgid ->
        thread-group-leader comm; base: the runtime address of g_clientListBehindGpusLock; tables: the driver tag's
        rm.tables.RmTables (apertures, the contiguous flag, the descriptor size limit)."""
        self.r = self.sp = self.nv = r
        nv = r
        self.comms = comms
        self.base = canon(base, r.virtual_bits)
        self.verify_parent = verify_parent
        self.sysmem, self.fbmem, self.virtual = (tables.addr(a) for a in ("SYSMEM", "FBMEM", "VIRTUAL"))
        self.contig_mask = tables.contiguous_mask
        md_size_max = tables.need("memdesc_size_max")
        self.rm_page = tables.need("rm_page_size")      # a descriptor's granularity at memdescCreate (mem_desc.c:385)
        self.nvoc = Nvoc(r)
        self.stats = WalkStats()
        self._nvoc_integrity_warnings: dict[tuple, str] = {}
        f = nv.field_offset
        # MapNode: key, pParent, pLeft, pRight; the RsResourceRef value follows the node (containers/map.c).
        self.o_key = f("MapNode", "key")
        self.o_parent = f("MapNode", "pParent")
        self.o_children = (f("MapNode", "pLeft"), f("MapNode", "pRight"))
        self.o_value = nv.sizeof("MapNode")
        self.o_node_map = f("MapNode", "pMap") if nv.has_field("MapNode", "pMap") else None   # PORT_IS_CHECKED_BUILD
        # the client list's head and each client's map, by member path (not taken at +0); the
        # list's count and nodeOffset are checked against what the walk finds
        self.o_list_head = f("RmClientList", "real.base.pHead")
        self.o_list_count = f("RmClientList", "real.base.count")
        self.o_list_nodeoff = f("RmClientList", "real.base.nodeOffset")
        self.o_ref_h = f("RsResourceRef", "hResource")
        self.o_ref_cid = f("RsResourceRef", "internalClassId")
        self.o_ref_pres = f("RsResourceRef", "pResource")
        self.o_ref_ppar = f("RsResourceRef", "pParentRef")
        # client list: ListNode {pPrev, pNext, pList}; the RmClient* is the list payload after the node.
        self.o_ln_next = f("ListNode", "pNext")
        self.o_ln_value = nv.sizeof("ListNode")
        self.o_rm_rs = f("RmClient", "__nvoc_base_RsClient")
        self.o_rm_pid = f("RmClient", "ProcID")
        self.o_rm_name = f("RmClient", "name")
        name_t = nv.field_type("RmClient", "name")
        if not name_t.get("count"):                     # no 100-byte stand-in for the ISF's own length
            raise ValueError(f"RmClient.name has no array length in this ISF ({name_t})")
        self.rm_name_len = int(name_t["count"])
        self.o_rs_h = f("RsClient", "hClient")
        self.o_rs_map = f("RsClient", "resourceMap.real.base")            # RsRefMap union -> NonIntrusiveMap -> MapBase
        self.o_map_root = f("MapBase", "pRoot")
        self.o_map_nodeoff = f("MapBase", "nodeOffset") if nv.has_field("MapBase", "nodeOffset") else None
        self.o_map_count = f("MapBase", "count") if nv.has_field("MapBase", "count") else None
        self.o_mem_md = f("Memory", "pMemDesc")
        self.o_mem_attr = f("Memory", "Attr")
        self.o_mem_attr2 = f("Memory", "Attr2")
        self.o_mem_type = f("Memory", "Type")
        self.o_mem_pitch = f("Memory", "Pitch")
        self.o_mem_owner = f("Memory", "isMemDescOwner") if nv.has_field("Memory", "isMemDescOwner") else None
        if (nv.has_field("Memory", "dupListItem") and nv.has_field("memCircularListItem", "pNext")
                and nv.has_field("memCircularListItem", "pPrev")):
            dl = f("Memory", "dupListItem")
            self.o_mem_dup_next = dl + f("memCircularListItem", "pNext")
            self.o_mem_dup_prev = dl + f("memCircularListItem", "pPrev")
        else:
            self.o_mem_dup_next = self.o_mem_dup_prev = None
        lacking = [n for n, o in (("Memory.isMemDescOwner", self.o_mem_owner),
                                  ("Memory.dupListItem {pNext, pPrev}", self.o_mem_dup_next)) if o is None]
        if lacking:  # Report the missing fields so that ownership checks remain explicit.
            self.stats.anomalies.append(coded("RM_NO_DUP_RING", f"{' and '.join(lacking)} not in this ISF: RM's "
                                              "owner flag and dup ring are not read (ring_check: unread)"))
        if self.o_node_map is None:                     # PORT_IS_CHECKED_BUILD is 0 from 575: not a silent skip
            self.stats.anomalies.append(coded("RM_NO_MAP_CHECK", "MapNode.pMap is not in this ISF: no resource node's "
                                              "map back-pointer is compared with its client's map (node_map_mismatch: "
                                              "not checked)"))
        self.o_md_as = f("MEMORY_DESCRIPTOR", "_addressSpace")
        self.o_md_size = f("MEMORY_DESCRIPTOR", "Size")
        self.o_md_kind = f("MEMORY_DESCRIPTOR", "_pteKind")
        self.o_md_adjust = f("MEMORY_DESCRIPTOR", "PteAdjust")
        self.o_md_flags = f("MEMORY_DESCRIPTOR", "_flags")
        self.o_md_gran = (f("MEMORY_DESCRIPTOR", "pageArrayGranularity")
                          if nv.has_field("MEMORY_DESCRIPTOR", "pageArrayGranularity") else None)
        self.o_md_ptes = f("MEMORY_DESCRIPTOR", "_pteArray")
        self.o_md_iommu = (f("MEMORY_DESCRIPTOR", "_pIommuMappings")
                           if nv.has_field("MEMORY_DESCRIPTOR", "_pIommuMappings") else None)
        if self.o_md_iommu is None:                     # not "RM made no DMA mapping" — the walk cannot tell
            self.stats.anomalies.append(coded("RM_NO_IOMMU_MAPPINGS", "MEMORY_DESCRIPTOR._pIommuMappings is not in "
                                              "this ISF: no SYSMEM descriptor's IOVA runs are read (iova_state '')"))
        self.o_iova_arr = f("IOVAMAPPING", "iovaArray")
        self.o_md_heap = f("MEMORY_DESCRIPTOR", "pHeap") if nv.has_field("MEMORY_DESCRIPTOR", "pHeap") else None
        self.o_md_dup = f("MEMORY_DESCRIPTOR", "DupCount") if nv.has_field("MEMORY_DESCRIPTOR", "DupCount") else None
        self.o_md_parent = (f("MEMORY_DESCRIPTOR", "_pParentDescriptor")
                            if nv.has_field("MEMORY_DESCRIPTOR", "_pParentDescriptor") else None)
        self.o_md_pagecount = (f("MEMORY_DESCRIPTOR", "PageCount")
                               if nv.has_field("MEMORY_DESCRIPTOR", "PageCount") else None)
        # the pteArray's entries as memdescCreate allocated them: RM's own count where the tag keeps one, else the
        # current PageCount (entry 0 when contiguous), as the tag's table says; table and ISF must agree
        bound = tables.need("pte_array_bound")
        has_pas = nv.has_field("MEMORY_DESCRIPTOR", "pageArraySize")
        self.o_md_arraysize = None
        if bound.get("field") == "pageArraySize":
            if not has_pas:
                raise ValueError(f"tag {tables.tag}'s table bounds the pteArray by MEMORY_DESCRIPTOR.pageArraySize, "
                                 "which this ISF does not have: the ISF is not this tag's")
            self.o_md_arraysize = f("MEMORY_DESCRIPTOR", "pageArraySize")
            self.bound_rule = "pageArraySize"
        elif bound.get("rule") == "PageCount":
            if has_pas:
                raise ValueError(f"tag {tables.tag}'s table derives the pteArray bound from PageCount, but this ISF "
                                 "has MEMORY_DESCRIPTOR.pageArraySize: the ISF is not this tag's")
            if self.o_md_pagecount is None:
                raise ValueError("MEMORY_DESCRIPTOR has neither pageArraySize nor PageCount in this ISF: the pteArray "
                                 "walk has no bound")
            self.bound_rule = "PageCount"
            self.stats.anomalies.append(coded(
                "RM_PTE_BOUND_FROM_PAGECOUNT", f"tag {tables.tag} keeps no pageArraySize: each pteArray walk is bounded "
                "by the descriptor's current PageCount (entry 0 when PHYSICALLY_CONTIGUOUS), the bound memdescCreate "
                "allocated, derived from source"))
        else:
            raise ValueError(f"tag {tables.tag}'s table has a pte_array_bound this walker does not know: {bound}")
        _o, arr = nv.member("MEMORY_DESCRIPTOR", "_pteArray")
        self.pte_size = int(arr.size) // int(nv.field_type("MEMORY_DESCRIPTOR", "_pteArray").get("count") or 1)
        if self.pte_size != 8:                          # the walk reads RmPhysAddr entries as u64
            raise ValueError(f"MEMORY_DESCRIPTOR._pteArray entries are {self.pte_size} bytes in this ISF, not 8")
        # memdescCreate: MdSize = sizeof(MEMORY_DESCRIPTOR) + 8 * PageCount <= the tag's limit; pageArraySize =
        # PageCount + 1 (sizeof counts _pteArray[1])
        self.max_array = (md_size_max - nv.sizeof("MEMORY_DESCRIPTOR")) // self.pte_size + 1
        self.heaps: collections.Counter = collections.Counter()    # pHeap of FBMEM memdescs -> count (fbmap: PMA)

    def for_gpu(self, clients, scope):
        """Select allocation and IOVA inputs before any address-based indexing."""
        from .gpuroute import partition
        return partition(self, clients, scope)

    # ------------------------------------------------------------------ reads (raise like Volatility)
    def _u64(self, va: int) -> int:
        v = self.sp.u64(va)
        if v is None:
            raise Unreadable(va)
        return v

    def _pointer(self, raw: int | None) -> int | None:
        """Stored 64-bit links must already be canonical kernel pointers.

        A symbol can arrive masked by Volatility. A raw field cannot. Never make
        user data or a damaged field point into the kernel by sign extension.
        """
        if not raw or is_kernel(raw, getattr(self.sp, "virtual_bits", 48)):
            return raw
        return None

    def _required_pointer(self, raw: int, slot: int) -> int:
        if not self._pointer(raw):
            raise Unreadable(slot)
        return raw

    def _u32(self, va: int) -> int:
        v = self.sp.u32(va)
        if v is None:
            raise Unreadable(va)
        return v

    def _warn(self, msg: str) -> None:
        if len(self.stats.warnings) < 200:
            self.stats.warnings.append(msg)
        else:
            self.stats.warnings_more += 1          # counted, not dropped silently

    # ------------------------------------------------------------------ resource map
    def parse_tree(self, root: int, who: str, map_addr: int | None = None) -> list[RefRow]:
        """Return one row per RsResourceRef in preorder, visiting the left subtree first.
        If map_addr is supplied, count and report pMap mismatches while retaining the row.
        """
        verify_parent = self.verify_parent
        visited: set[int] = set()
        stack = [(root, 0)]
        rows: list[RefRow] = []
        while stack:
            node, came_from = stack.pop()
            if node == 0:
                continue
            if node in visited:
                self.stats.cycles += 1
                self._warn(f"{who}: cycle - node {node:#x} reached again from {came_from:#x}; skipping")
                continue
            visited.add(node)
            if not self._pointer(node) or not self.sp.is_valid(node):
                self.stats.nodes_unmapped += 1
                continue
            try:
                key = self._u64(node + self.o_key)
                parent = self._u64(node + self.o_parent)
                children = [self._u64(node + o) for o in self.o_children]
                ref = node + self.o_value
                h = self._u32(ref + self.o_ref_h)
                cid = self._u32(ref + self.o_ref_cid)
                p_res = self._u64(ref + self.o_ref_pres)
                p_par = self._u64(ref + self.o_ref_ppar)
                if self._pointer(p_res) is None:
                    raise Unreadable(ref + self.o_ref_pres)
            except Unreadable:
                self.stats.nodes_unreadable += 1
                continue
            if verify_parent and parent != came_from:
                if came_from == 0:
                    self.stats.root_parent_nonnull += 1
                    self._warn(f"{who}: root {node:#x} has pParent={parent:#x}; parent verification disabled")
                    verify_parent = False
                else:
                    self.stats.pruned += 1
                    self._warn(f"{who}: node {node:#x} pParent={parent:#x} != {came_from:#x}; pruning")
                    continue
            if key != h:
                self.stats.key_mismatch += 1
            if map_addr is not None and self.o_node_map is not None:
                pm = self.sp.u64(node + self.o_node_map)
                if pm != map_addr:
                    self.stats.node_map_mismatch += 1
                    self._warn(f"{who}: node {node:#x} pMap={pm if pm is None else hex(pm)} is not the client's "
                               f"resource map {map_addr:#x}")
            parent_h = 0
            if p_par:
                v = self.sp.u32(p_par + self.o_ref_h) if self._pointer(p_par) else None
                if v is None:
                    self.stats.parent_unreadable += 1
                parent_h = v if v is not None else 0
            rows.append(RefRow(base=node, h_resource=h, parent=parent_h, class_id=cid, p_resource=p_res,
                               mem=self.memory_info(p_res, cid)))
            for child in reversed(children):
                if child:
                    stack.append((child, node))
        return rows

    # ------------------------------------------------------------------ Memory objects
    def memory_info(self, p_res: int, cid: int) -> MemInfo:
        m = MemInfo()
        if p_res == 0:
            return m
        mem = self.nvoc.cast(p_res, cid, "Memory")
        if mem is None:
            return m
        try:
            md = self._u64(mem + self.o_mem_md)
            attr = self._u32(mem + self.o_mem_attr)
            m.type = self._u32(mem + self.o_mem_type)
            m.attr_dec = attr
            m.pitch = self._u32(mem + self.o_mem_pitch)
            m.attr = attr
            m.attr2 = self._u32(mem + self.o_mem_attr2)
            if md == 0:
                m.aspace = "NULL"
                return m
            if self._pointer(md) is None:
                self.stats.pte_unreadable += 1
                self._warn(f"invalid Memory.pMemDesc {md:#x} at {mem:#x}")
                raise Unreadable(mem + self.o_mem_md)
            aspace = self._u32(md + self.o_md_as)
            m.memdesc = md
            from .gpuroute import tag_memory
            m.gpu = tag_memory(self.r, mem, md)
            m.memdesc_root, m.memdesc_root_verified = self._memdesc_root(md)
            if self.o_md_dup is not None:
                m.dup_count = self.sp.u32(md + self.o_md_dup)
            self._dup_ring(mem, m)
            m.aspace = aspace
            m.size = self._u64(md + self.o_md_size)
            m.kind = self._u32(md + self.o_md_kind)
            if self.o_md_pagecount is not None:
                m.page_count = self.sp.u64(md + self.o_md_pagecount)
            if self.o_md_arraysize is not None:
                m.page_array_size = self.sp.u64(md + self.o_md_arraysize)
            if aspace == self.fbmem and self.o_md_heap is not None:
                heap = self.sp.u64(md + self.o_md_heap)
                if self._pointer(heap) and m.memdesc_root_verified:
                    self.heaps[heap] += 1
        except Unreadable:
            m.aspace = "?"
            return m
        m.v17_skip = self.nvoc.name_of(cid) in NO_PTEARRAY
        notes: list[str] = []
        try:
            runs, pages, short = self._memdesc_runs(md, aspace, m, notes)
        except PastArray as e:
            m.pte, m.pte_note = "past_array", "; ".join(notes + [e.why])
            self.stats.pte_past_array += 1
            return m
        except Unreadable:
            m.pte = "?"
            m.pte_note = "; ".join(notes)
            self.stats.pte_unreadable += 1
            return m
        m.pte, m.runs, m.pages = "ok", runs, pages
        if short:
            self.stats.pte_short += 1
        m.pte_note = "; ".join(([short] if short else []) + notes)
        if aspace == self.sysmem:
            try:
                m.iova, m.iova_state, m.iova_note = self._iova_runs(md, m.size, m.page_count)
                if m.iova_note:
                    self.stats.iova_short += 1
            except PastArray as e:
                m.iova, m.iova_state, m.iova_note = [], "past_array", e.why
                self.stats.iova_past_array += 1
            except Unreadable:
                m.iova, m.iova_state = [], "?"
                self.stats.iova_unreadable += 1
        return m

    def _dup_ring(self, mem: int, m: MemInfo) -> None:
        """RM's own record of who constructed on the memdesc and who shares it by dup: isMemDescOwner and the
        dupListItem neighbours (Memory VAs). Unreadable values stay None; nothing here changes the row otherwise."""
        m.memory_obj = mem
        if self.o_mem_owner is not None:
            v = self.sp.read(mem + self.o_mem_owner, 1)
            m.memdesc_owner = None if v is None else v[0] != 0
        if self.o_mem_dup_next is not None:
            for attr, off in (("dup_next", self.o_mem_dup_next), ("dup_prev", self.o_mem_dup_prev)):
                v = self.sp.u64(mem + off)
                setattr(m, attr, self._pointer(v))

    def _memdesc_root(self, md: int) -> tuple[int, bool]:
        """Follow _pParentDescriptor to the memdesc that owns the pages (memdescCreateSubMem children point at their
        parent). Failed chains keep the original descriptor as an unverified identity;
        the last readable link must not be mistaken for a verified allocation root."""
        original = md
        if self.o_md_parent is None:
            return md, False
        seen = {md}
        for _ in range(16):
            p = self._pointer(self.sp.u64(md + self.o_md_parent))
            if p is None:
                self.stats.memdesc_parent_unreadable += 1
                return original, False
            if p == 0:
                return md, True
            if p in seen:
                self.stats.memdesc_parent_loop += 1
                return original, False
            seen.add(p)
            md = p
        self.stats.memdesc_parent_chain_cut += 1
        return original, False

    @staticmethod
    def _merge(runs: list, start: int, end: int) -> None:
        if runs and runs[-1][1] == start:
            runs[-1] = (runs[-1][0], end)
        else:
            runs.append((start, end))

    def _memdesc_runs(self, md: int, aspace: int, m: MemInfo, notes: list) -> tuple[list, int, str]:
        """Compute byte-accurate runs and page counts using memdescGetPhysAddr semantics.

        Apply PteAdjust to the byte offset, then add it to pteArray[0] for contiguous
        allocations or use the quotient and remainder by granularity for paged ones.
        Record an early zero entry because it can be a valid framebuffer offset or
        the end of a partially filled array. Report zero granularity and page counts
        exceeding PageCount. Check pageArraySize before reading the requested entries
        and raise PastArray for an invalid size or out-of-bounds request.
        """
        size_b = self._u64(md + self.o_md_size)
        adjust = self._u32(md + self.o_md_adjust)
        flags = self._u64(md + self.o_md_flags)
        contig = bool(flags & self.contig_mask) or aspace == self.virtual
        gran_raw = self._u32(md + self.o_md_gran) if self.o_md_gran is not None else None
        if gran_raw == 0:                               # a live memdesc always has one (mem_desc.c:385)
            self.stats.gran_zero += 1
            notes.append(f"pageArrayGranularity 0 (freed or garbage): RM_PAGE_SIZE ({self.rm_page // 1024} KiB) taken")
        gran = gran_raw or self.rm_page
        pte0 = md + self.o_md_ptes
        if size_b == 0:
            return [], 0, ""
        first, last = (0, 0) if contig else (adjust // gran, (adjust + size_b - 1) // gran)
        m.pte_entries = last - first + 1
        if self.bound_rule == "pageArraySize":
            if m.page_array_size is None:
                raise Unreadable(md + self.o_md_arraysize)
            self._within(m.page_array_size, last, self.max_array, "pageArraySize", "pteArray")
        else:                                   # memdescCreate allocated 1 entry (contiguous) or PageCount + 1
            if m.page_count is None:
                raise Unreadable(md + self.o_md_pagecount)
            self._within(1 if contig else m.page_count, last, self.max_array,
                         "the derived bound (contiguous: 1)" if contig else "the derived bound (PageCount)", "pteArray")
        if contig:
            base = self._u64(pte0) + adjust
            return [(base, base + size_b)], 1, ""
        if m.page_count is not None and last + 1 > m.page_count:
            self.stats.pagecount_exceeded += 1                  # RM: "in the future PageCount will be accurate"
            notes.append(f"reads entries up to {last + 1}, RM's PageCount is {m.page_count}")
        runs: list = []
        pages = 0
        short = ""
        for i in range(first, last + 1):
            p = self._u64(pte0 + i * self.pte_size)
            if p == 0:
                short = f"stopped at a zero entry (page {i - first + 1} of {last - first + 1})"
                break
            pages += 1
            start = p + (adjust % gran if i == first else 0)
            end = p + ((adjust + size_b - 1) % gran + 1 if i == last else gran)
            self._merge(runs, start, end)
        return runs, pages, short

    @staticmethod
    def _within(size: int, last: int, limit: int | None, name: str, array: str) -> None:
        """Entries 0..last of an array of `size` entries (RM's own count): PastArray unless last < size and, when
        `limit` is given, size <= limit (the most entries a live descriptor's array can have)."""
        if limit is not None and size > limit:
            raise PastArray(f"{name} {size} is over the {limit} entries memdescCreate allocates: not a live "
                            f"descriptor's; {array} not read")
        if last >= size:
            raise PastArray(f"the walk needs {array} entries up to {last + 1}, {name} is {size}: not read")

    def _iova_runs(self, md: int, size_b: int, page_count: int | None, *, mapping: int | None = None) -> tuple[list, str, str]:
        """Read iovaArray[] of an explicitly selected mapping, or the legacy single-GPU head.
        Multi-GPU analyses select and validate the list in vol.gpuroute first.
        one entry per page of the memdesc's granularity or one entry when physically contiguous. The addresses the
        GPU's PTEs hold for this memory behind an IOMMU. Returns (runs, state, note): state "none" when there is no
        mapping, or "ok"; note when a zero entry ended the walk before the last page; unreadable memory raises
        Unreadable. iovaArray has PageCount entries when not contiguous (io_vaspace.c
        _iovaspaceCreateMappingDataFromMemDesc): a walk past them, or with PageCount unread, raises PastArray. Only
        reached for a descriptor whose pteArray walk was read (memory_info), so it never needs more entries than
        that descriptor's pageArraySize allows."""
        if self.o_md_iommu is None:                     # not in the ISF: unknown, not "no mapping"
            return None, "", ""
        p = self._u64(md + self.o_md_iommu) if mapping is None else mapping
        if p == 0 or size_b == 0:
            return [], "none", ""
        self._required_pointer(p, md + self.o_md_iommu)
        # The legacy unscoped head needs the same raw backlink proof as a GPU-selected mapping.
        if self.r.get("IOVAMAPPING", p, "pPhysMemDesc") != md:
            raise Unreadable(p)
        arr0 = p + self.o_iova_arr
        adjust = self._u32(md + self.o_md_adjust)
        contig = bool(self._u64(md + self.o_md_flags) & self.contig_mask)
        gran = (self._u32(md + self.o_md_gran) if self.o_md_gran is not None else 0) or self.rm_page
        if contig:
            base = self._u64(arr0) + adjust
            return [(base, base + size_b)], "ok", ""
        first, last = adjust // gran, (adjust + size_b - 1) // gran
        if page_count is None:
            raise PastArray("PageCount unread: iovaArray's size unknown, not read")
        self._within(page_count, last, None, "PageCount", "iovaArray")
        runs: list = []
        note = ""
        for i in range(first, last + 1):
            a = self._u64(arr0 + i * self.pte_size)
            if a == 0:
                note = f"stopped at a zero entry (page {i - first + 1} of {last - first + 1})"
                break
            start = a + (adjust % gran if i == first else 0)
            end = a + ((adjust + size_b - 1) % gran + 1 if i == last else gran)
            self._merge(runs, start, end)
        return runs, "ok", note

    # ------------------------------------------------------------------ clients
    def _rm_name(self, rm: int) -> str:
        """Read RmClient.name in eight-byte chunks up to the first NUL."""
        out = bytearray()
        va = rm + self.o_rm_name
        while len(out) < self.rm_name_len:
            n = min(8, self.rm_name_len - len(out))
            b = self.sp.read(va + len(out), n)
            if b is None:
                # Retry one byte at a time so unreadable bytes after the NUL do not invalidate the name.
                for i in range(n):
                    c = self.sp.read(va + len(out), 1)
                    if c is None:
                        raise Unreadable(va + len(out))
                    if c == b"\0":
                        return out.decode("utf-8", errors="replace")
                    out += c
                continue
            if b"\0" in b:
                out += b.split(b"\0", 1)[0]
                break
            out += b
        return out.decode("utf-8", errors="replace")

    def _check_list_header(self) -> None:
        """listInit_IMPL (containers/list.c:44) sets a non-intrusive list's nodeOffset to -sizeof(ListNode): the value
        follows the node, where the walk reads it. Anything else is counted and warned; the walk reads on regardless."""
        u = self.sp.u32(self.base + self.o_list_nodeoff)
        no = None if u is None else (u - (1 << 32) if u >> 31 else u)
        if no != -self.o_ln_value:
            self.stats.list_node_offset_mismatch += 1
            self._warn(f"client list nodeOffset {no} is not -sizeof(ListNode) = {-self.o_ln_value}; RmClient* read at "
                       "node + sizeof(ListNode) regardless")

    def _check_count(self, va: int | None, found: int, counter: str, what: str, unit: str) -> None:
        """RM's own element count (ListBase.count / MapBase.count: list.c:420/208, map.c:897/297) against what the
        walk found: counted and warned, never corrected (an image taken while RM changed a list can differ)."""
        if va is None:
            return
        n = self.sp.u32(va)
        if n != found:
            setattr(self.stats, counter, getattr(self.stats, counter) + 1)
            self._warn(f"{what} {n} != {found} {unit}")

    def sync_cast_failures(self) -> list:
        """Refresh per-class/base diagnostics after consumers perform additional NVOC casts.

        Replace earlier counts rather than appending duplicates. Return only new or changed notes so a producer
        can log late failures without repeating the walk's warnings. Other anomaly codes remain untouched.
        """
        previous = [str(a) for a in self.stats.anomalies if code_of(a) == "RM_CAST_FAILED"]
        notes = []
        for (cid, base), n in sorted(self.nvoc.failures.items()):
            detail = (f"class {cid:#x} ({self.nvoc.name_of(cid) or '?'}): {n} object(s) could not be resolved as "
                      f"{base}; resource details and ownership may be incomplete")
            notes.append(detail)
        if notes == previous:
            return []
        previous_details = set(previous)
        self.stats.anomalies = [a for a in self.stats.anomalies if code_of(a) != "RM_CAST_FAILED"]
        for detail in notes:
            self.stats.anomalies.append(coded("RM_CAST_FAILED", detail))
        changed = [a for a in self.stats.anomalies if code_of(a) == "RM_CAST_FAILED" and str(a) not in previous_details]
        for a in changed:
            self._warn(f"RM_CAST_FAILED: {a}")
        return changed

    def sync_nvoc_diagnostics(self) -> list[str]:
        """Refresh walk integrity diagnostics derived from NVOC before a consumer snapshots them.

        Return new/changed warning text for the producer's log. Keep warning history bounded by _warn, with
        separate current group state so repeated refreshes remain silent even after that history fills.
        """
        changed = [f"RM_CAST_FAILED: {a}" for a in self.sync_cast_failures()]
        self.stats.rtti_mismatch = sum(self.nvoc.rtti_mismatch.values())
        self.stats.nvoc_relatives_cut = len(self.nvoc.relatives_cut)
        notes = {}
        for (cid, base), n in sorted(self.nvoc.rtti_mismatch.items()):
            notes[("rtti", cid, base)] = (f"class {cid:#x} ({self.nvoc.name_of(cid) or '?'}): {n} object(s) whose own "
                                        f"RTTI is not the class's; not cast to {base}")
        for cid, n in sorted(self.nvoc.relatives_cut.items()):
            notes[("relatives", cid)] = (f"class {cid:#x} ({self.nvoc.name_of(cid) or '?'}): {n} NVOC relatives "
                                        "beyond the cast limit were not read")
        for key, note in notes.items():
            if self._nvoc_integrity_warnings.get(key) != note:
                self._warn(note)
                changed.append(note)
        self._nvoc_integrity_warnings = notes
        return changed

    def walk(self) -> list[ClientRec]:
        if not self._pointer(self.base) or not self.sp.is_valid(self.base):
            raise ValueError(f"base {self.base:#x} (g_clientListBehindGpusLock) is not mapped in the kernel space")
        comms: dict[int, str] = {}
        if self.comms is not None:
            try:
                comms = self.comms()
            except (MemoryError, RecursionError):  # These failures must propagate to the caller.
                raise
            except Exception as e:  # Keep the resource walk available when process names cannot be read.
                self._warn(f"could not build tgid->comm map from init_task: {e}")
        clients: dict[int, ClientRec] = {}
        seen: set[int] = set()
        self._check_list_header()
        node = self._u64(self.base + self.o_list_head)
        while node != 0:
            if node in seen:
                self.stats.stopped = f"client list cycle at {node:#x}"
                break
            seen.add(node)
            try:
                self._required_pointer(node, node)
                rm = self._u64(node + self.o_ln_value)
                self._required_pointer(rm, node + self.o_ln_value)
                following = self._u64(node + self.o_ln_next)
                thread = self._rm_name(rm)
                pid = self._u32(rm + self.o_rm_pid)
                proc = comms.get(pid, "(exited)" if comms else "?")
                rs = rm + self.o_rm_rs
                if rs in clients:                       # the same RmClient behind two list nodes: counted, not merged
                    self.stats.client_duplicate += 1
                    self._warn(f"client list node {node:#x}: RmClient {rm:#x} (RsClient {rs:#x}) already walked")
                    node = following
                    continue
                h_client = self._u32(rs + self.o_rs_h)
                root = self._u64(rs + self.o_rs_map + self.o_map_root)
                who = f"{thread}[{pid}]"
                if self.o_map_nodeoff is not None:
                    u = self.sp.u32(rs + self.o_rs_map + self.o_map_nodeoff)               # NvS32
                    no = None if u is None else (u - (1 << 32) if u >> 31 else u)
                    if no != -self.o_value:
                        self.stats.node_offset_mismatch += 1
                        self._warn(f"{who}: resource map nodeOffset {no} is not -sizeof(MapNode) = {-self.o_value}; "
                                   "values read at node + sizeof(MapNode) regardless")
                rows = self.parse_tree(root, who, rs + self.o_rs_map)
                self._check_count(rs + self.o_rs_map + self.o_map_count if self.o_map_count is not None else None,
                                  len(rows), "map_count_mismatch", f"{who}: resource map count", "refs walked")
                clients[rs] = ClientRec(rm=rm, rs=rs, proc=proc, thread=thread, pid=pid, h_client=h_client, rows=rows)
            except Unreadable as e:
                self.stats.stopped = f"client list node {node:#x} unreadable ({e.args[0]:#x}); stopping"
                break
            node = following
        if not self.stats.stopped:                      # a walk that stopped early is not the whole list
            self._check_count(self.base + self.o_list_count, len(seen), "list_count_mismatch", "client list count",
                              "nodes walked")
        out = list(clients.values())
        from .channels import resource_link
        rejected = 0
        # class names: every row of a class gets the RTTI name once any object of that class resolved
        for c in out:
            for r in c.rows:
                r.class_name = self.nvoc.name_of(r.class_id) or ""
                if not r.p_resource:
                    r.src = "tree-freed"
                elif r.mem.memdesc:
                    # Map membership alone cannot prove a process owns this
                    # resource. Retain the raw record even when its links fail.
                    proof = resource_link(self, c, r)
                    r.mem.resource_link_verified = proof["verified"]
                    if not proof["verified"]:
                        rejected += 1
                        failed = [k for k, ok in proof["checks"].items() if not ok]
                        if proof["node_map"] is False:
                            failed.append("node_map")
                        self._warn(f"memory reference at {r.base:#x} in client {c.rs:#x} excluded from "
                                   f"attribution ({', '.join(failed)})")
        if rejected:
            self.stats.anomalies.append(coded("RM_RESOURCE_LINK_UNVERIFIED",
                f"{rejected} memory reference(s) with missing or contradictory client or resource links "
                "excluded from attribution"))
        self.stats.clients = len(out)
        self.stats.refs = sum(len(c.rows) for c in out)
        self.sync_nvoc_diagnostics()
        return out
