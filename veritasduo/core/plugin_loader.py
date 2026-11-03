import importlib.util
from pathlib import Path
from typing import List, Dict, Any


def discover_plugins(plugins_dir: str = "veritasduo/plugins") -> List[Dict[str, Any]]:
    """Descobre e carrega plugins modulares na pasta veritasduo/plugins."""
    loaded = []
    base = Path(plugins_dir)
    if not base.exists():
        return loaded

    for py_file in base.glob("*.py"):
        if py_file.name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(py_file.stem, py_file)
        if spec and spec.loader:
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            if hasattr(module, "PLUGIN_META"):
                loaded.append(module.PLUGIN_META)
    return loaded
