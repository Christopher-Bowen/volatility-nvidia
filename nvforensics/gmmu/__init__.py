"""Decode GPU page tables and translate virtual addresses.

The walker uses the driver's page-table format. The instance-block finder
locates candidate address spaces, and VaSpace translates a selected space.
"""
