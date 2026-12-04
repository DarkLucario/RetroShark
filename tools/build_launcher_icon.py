import sys
from pathlib import Path
from xml.etree import ElementTree as ET


ANDROID = "http://schemas.android.com/apk/res/android"
SVG = "http://www.w3.org/2000/svg"
ET.register_namespace("android", ANDROID)


def attribute(name):
    return f"{{{ANDROID}}}{name}"


def main(svg_path, output_path):
    artwork = ET.parse(svg_path).getroot()
    left, top, width, height = map(float, artwork.attrib["viewBox"].split())
    scale = 64 / max(width, height)
    vector = ET.Element("vector", {
        attribute("width"): "108dp",
        attribute("height"): "108dp",
        attribute("viewportWidth"): "108",
        attribute("viewportHeight"): "108",
    })
    group = ET.SubElement(vector, "group", {
        attribute("scaleX"): str(scale),
        attribute("scaleY"): str(scale),
        attribute("translateX"): str(54 - (left + width / 2) * scale),
        attribute("translateY"): str(54 - (top + height / 2) * scale),
    })
    paths = artwork.findall(f"{{{SVG}}}path")
    if not paths:
        raise ValueError("The launcher SVG must contain filled paths")
    for path in paths:
        ET.SubElement(group, "path", {
            attribute("fillColor"): path.attrib["fill"],
            attribute("pathData"): path.attrib["d"],
        })
    output_path.parent.mkdir(parents=True, exist_ok=True)
    ET.indent(vector)
    ET.ElementTree(vector).write(output_path, encoding="utf-8", xml_declaration=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
