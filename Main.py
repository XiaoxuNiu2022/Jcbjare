import subprocess
import sys
import os
import time
from lxml import etree
import glob
from pathlib import Path
import re
from packaging import version

def run_command(cmd, cwd=None, check=True):
    print(f"execute command: {cmd}")
    try:
        result = subprocess.run(cmd, shell=True, cwd=cwd, check=check)
        return result.returncode == 0
    except subprocess.CalledProcessError as e:
        print(f"Command execution failed: {e}")
        return False


def modify_pom_properties(pom_file_path,properties_to_update):
    try:
        parser = etree.XMLParser(remove_blank_text=True)
        tree = etree.parse(pom_file_path, parser)
        root = tree.getroot()
        ns = {'maven': 'http://maven.apache.org/POM/4.0.0'}
        properties = root.find('maven:properties', ns)
        if properties is None:
            return False
        updated_count = 0
        for prop_name, prop_value in properties_to_update.items():
            prop_element = properties.find(f'maven:{prop_name}', ns)
            if prop_element is not None:
                old_value = prop_element.text
                prop_element.text = prop_value
                updated_count += 1
            else:
                print(f"Warning: Property not found in pom.xml {prop_name}")
        if updated_count == 0:
            return False
        tree.write(pom_file_path, pretty_print=True, encoding='utf-8', xml_declaration=True)
        return True
    except Exception as e:
        print(f"Failed to modify pom.xml file: {e}")
        return False

def main():
    maven_project_path = Path("D:/boshi_code/jcbjare/revapi")
    cmd_project_path = Path("D:/boshi_code/jcbjare/japicc")
    python_project_path = Path("D:/boshi_code/jcbjare")

    jar_files = glob.glob(str(cmd_project_path / "*.jar"))
    if jar_files:
        for jar_file in jar_files:
            jar_path = Path(jar_file)
            try:
                if jar_path.exists():
                    jar_path.unlink()
                    print(f"✓ Deleted: {jar_path.name}")
                else:
                    print(f"⚠ File does not exist: {jar_path.name}")
            except Exception as e:
                print(f"✗ Deleted failed: {jar_path.name} - {e}")
    else:
        print("No JAR files found")

    report_files = [
        maven_project_path / "target/site/revapi-report.html",
        cmd_project_path / "japicc_report.html",
        python_project_path / "report.csv"
    ]
    for report_file in report_files:
        try:
            if report_file.exists():
                report_file.unlink()
                print(f"✓ Deleted: {report_file.name}")
            else:
                print(f"⚠ File does not exist: {report_file.name}")
        except Exception as e:
            print(f"✗ Deleted failed: {report_file.name} - {e}")

    print("\n=== 1：run revapi ===")

    pom_file_path = maven_project_path / "pom.xml"
    print(pom_file_path)

    if modify_pom_properties(pom_file_path,properties_to_update):
        print("pom.xml File modification successful！")
    else:
        print("pom.xml File modification failed！")

    if not run_command("mvn initialize revapi:report", cwd=maven_project_path):
        print("Maven project execution failed！")
        sys.exit(1)

    revapi_report = maven_project_path / "target/site/revapi-report.html"

    if revapi_report.exists():
        print("✓ revapi execution successful - report file{} has been generated".format(revapi_report))
    else:
        print("✗ revapi execution failed - report file does not exist")


    jar_files = glob.glob(str(cmd_project_path / "*.jar"))


    def extract_version(jar_name):

        m = re.search(r"(\d+\.\d+\.\d+)", jar_name)
        if m:
            return m.group(1)
        return "0.0.0"

    jar_files.sort(key=lambda f: version.parse(extract_version(os.path.basename(f))))

    jar_old = jar_files[0]
    jar_new = jar_files[-1]
    old_name = str(os.path.basename(jar_old))
    new_name = str(os.path.basename(jar_new))


    print("\n=== 2：run japicc ===")

    perl_path = r"D:\software\perl\perl\bin\perl.exe"
    command = [perl_path, "japi-compliance-checker.pl", "-lib", "report", "-report-path", "japicc_report.html",
               old_name, new_name]
    print(f"Command execution: {' '.join(command)}")
    result = subprocess.run(command, cwd=cmd_project_path, capture_output=True, text=True)

    if "Report:" in result.stdout or os.path.exists(cmd_project_path / "japicc_report.html"):
        print("✓ Command execution successful!")
        print("Output:", result.stdout)

        japicc_report = cmd_project_path / "japicc_report.html"
        if japicc_report.exists():
            print("✓ japicc execution successful - report file{} has been generated".format(japicc_report))
        else:
            print("✗ japicc execution failed - report file does not exist")
    else:
        print("✗ Command execution failed!")
        print("Result code:", result.returncode)
        if result.stderr:
            print("Error message:", result.stderr)
        if result.stdout:
            print("Output message:", result.stdout)

    print("\n=== 3：run jcbjare ===")
    if not run_command("python jcbjare_all.py", cwd=python_project_path):
        print("Python project execution failed！")
        sys.exit(1)
    jcbjare_report=python_project_path / "report.csv"
    if jcbjare_report.exists():
        print("✓ jcbjare execution successful - report file{} has been generated".format(jcbjare_report))
    else:
        print("✗ jcbjare execution failed - report file does not exist")

    print("\nAll project execution completed！")
    print(old_name +"  "+ new_name)

if __name__ == "__main__":

    properties_to_update = {
        # Maven Addresses for Older Versions of Software
        'old.groupId': 'joda-time',
        'old.artifactId': 'joda-time',
        'old.version': '2.1',

        # Maven Addresses for New Versions of Software
        'new.groupId': 'joda-time',
        'new.artifactId': 'joda-time',
        'new.version': '2.2'
    }
    main()
