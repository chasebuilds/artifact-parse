from artifact_parse.binary import iso as iso_out
from artifact_parse.lnk import parse_lnk
from builders import lnk_builder as lb
from builders.common import iso


def test_local_link():
    lnk = parse_lnk(lb.build_lnk())
    assert lnk.target_path == lb.LOCAL_PATH
    assert lnk.id_list_path == lb.LOCAL_PATH
    assert iso_out(lnk.created) == iso(lb.CREATED)
    assert iso_out(lnk.accessed) == iso(lb.ACCESSED)
    assert iso_out(lnk.modified) == iso(lb.MODIFIED)
    assert lnk.file_size == lb.FILE_SIZE
    assert lnk.strings == lb.STRINGS
    assert {"HasLinkTargetIDList", "HasLinkInfo", "IsUnicode"} <= set(lnk.flags)
    li = lnk.link_info
    assert li["drive_type"] == "FIXED" and li["drive_serial"] == "1234ABCD"
    assert li["volume_label"] == "OS"
    root = lnk.shell_items[0]
    assert root["type"] == "root_folder" and root["name"] == "My Computer"
    last = lnk.shell_items[-1]
    assert last["long_name"] == "report.docx" and last["file_size"] == lb.FILE_SIZE


def test_extra_blocks():
    blocks = {b["type"]: b for b in parse_lnk(lb.build_lnk()).extra}
    tr = blocks["TrackerDataBlock"]
    assert tr["machine_id"] == lb.MACHINE
    assert tr["droid_file"] == str(lb.DROID_FILE)
    assert tr["droid_volume"] == str(lb.VOLUME_GUID)
    assert tr["mac_address"] == lb.MAC
    assert tr["droid_time"] == iso(lb.DROID_TIME)
    assert blocks["KnownFolderDataBlock"]["known_folder"] == lb.DOCUMENTS_FOLDER
    env = blocks["EnvironmentVariablesDataBlock"]
    assert env["target_unicode"] == env["target_ansi"] == "%USERPROFILE%\\Documents\\report.docx"


def test_network_link():
    lnk = parse_lnk(lb.build_lnk(network=True))
    assert lnk.link_info["network_path"] == lb.SHARE + "\\report.docx"
    assert lnk.link_info["device_name"] == "Z:"
    assert lnk.target_path == lb.SHARE + "\\report.docx"
