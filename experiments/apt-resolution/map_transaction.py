import argparse
import json
from pathlib import Path
import re
import resource

from prepare import metadata_records


def map_transaction(output, metadata):
    if len(output.encode()) > 8 * 1024 * 1024:
        raise ValueError("Solver output limit")
    if output.count("APT_SIMULATION_BEGIN\n") != 1 or output.count("APT_SIMULATION_END\n") != 1:
        raise ValueError("Missing complete simulation")
    base = output.split("BASE_STATUS_BEGIN\n", 1)[1].split("BASE_STATUS_END\n", 1)[0]
    installed = {fields["Package"]: fields for fields in metadata_records(base)
                 if fields.get("Status") == "install ok installed"}
    simulation = output.split("APT_SIMULATION_BEGIN\n", 1)[1].split("APT_SIMULATION_END\n", 1)[0]
    wanted = set()
    for line in simulation.splitlines():
        if line.startswith("Inst "):
            match = re.fullmatch(r"Inst (\S+)(?: \[[^]]+\])? \((\S+) .*\[([^]]+)\]\)", line)
            if match is None:
                raise ValueError("Unsupported install output")
            name, version, architecture = match.groups()
            wanted.add((name.removesuffix(":" + architecture), version))
    if len(wanted) > 4096:
        raise ValueError("Transaction package limit")
    available = {}
    retained_bytes = 0
    for record in metadata:
        fields = record["fields"]
        if (fields["Package"], fields["Version"]) not in wanted:
            continue
        retained_bytes += len(json.dumps(record).encode())
        if retained_bytes > 16 * 1024 * 1024:
            raise ValueError("Selected metadata memory limit")
        available.setdefault((fields["Package"], fields["Version"]), []).append(record)
    transactions = []
    for line in simulation.splitlines():
        if line.startswith("Inst "):
            match = re.fullmatch(r"Inst (\S+)(?: \[[^]]+\])? \((\S+) .*\[([^]]+)\]\)", line)
            if match is None:
                raise ValueError("Unsupported install output: " + line)
            name, version, architecture = match.groups()
            name = name.removesuffix(":" + architecture)
            candidates = [record for record in available.get((name, version), [])
                          if record["fields"]["Architecture"] in (architecture, "all")]
            if not candidates:
                raise ValueError("Selected version absent from authenticated indexes")
            identities = {(record["fields"]["Filename"], record["fields"]["Size"],
                           record["fields"]["SHA256"]) for record in candidates}
            if len(identities) != 1:
                raise ValueError("Ambiguous archive identity across indexes")
            transactions.append({"action": "install", "raw": line, "metadata": candidates})
            installed[name] = candidates[0]["fields"]
        elif line.startswith("Remv "):
            raise ValueError("Unexpected removal requires review")
        elif line.startswith("Conf "):
            if re.fullmatch(r"Conf \S+ \(\S+ .*\[[^]]+\]\)", line) is None:
                raise ValueError("Unsupported configure output")
            name = line.split()[1]
            selected = [entry["metadata"] for entry in transactions
                        if entry["action"] == "install" and entry["metadata"][0]["fields"]["Package"] == name]
            if len(selected) != 1:
                raise ValueError("Configuration without one mapped install")
            transactions.append({"action": "configure", "raw": line, "metadata": selected[0]})
        elif line.startswith("Purg "):
            raise ValueError("Unexpected purge in installation simulation")
        elif not line.strip() or line.startswith(" "):
            continue
        elif line.startswith(("Reading package lists", "Building dependency tree", "Reading state information",
                              "The following additional packages will be installed:", "Suggested packages:",
                              "Recommended packages:", "The following NEW packages will be installed:",
                              "The following packages will be upgraded:", "The following packages have been kept back:",
                              "NOTE: This is only a simulation!", "Need to get ", "After this operation,")):
            continue
        elif re.fullmatch(r"\d+ upgraded, \d+ newly installed, 0 to remove and \d+ not upgraded\.", line):
            continue
        else:
            raise ValueError("Unrecognized solver output requires review: " + line)
    if not transactions:
        raise ValueError("Empty transaction is not expected for this base")
    return {"transactions": transactions, "resulting_installed_state": installed,
            "limit": "Parsed simulation only, not full closure acceptance. Unchanged base entries derive from the pinned image, not proof their archives exist in these indexes."}


def stream_metadata(path):
    if path.stat().st_size > 256 * 1024 * 1024:
        raise ValueError("Metadata input limit")
    with path.open() as stream:
        while line := stream.readline(2 * 1024 * 1024 + 1):
            if len(line) > 2 * 1024 * 1024:
                raise ValueError("Metadata record limit")
            yield json.loads(line)


def main():
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024 * 1024,) * 2)
    parser = argparse.ArgumentParser()
    parser.add_argument("solver", type=Path)
    parser.add_argument("metadata", type=Path)
    parser.add_argument("output", type=Path)
    arguments = parser.parse_args()
    if arguments.solver.stat().st_size > 8 * 1024 * 1024:
        raise ValueError("Solver output limit")
    result = map_transaction(arguments.solver.read_text(), stream_metadata(arguments.metadata))
    with arguments.output.open("w") as stream:
        json.dump(result, stream)
        stream.write("\n")


if __name__ == "__main__":
    main()
