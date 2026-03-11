##### Jcbjare



###### Development Environment

- **Operating System**: Windows 10
- **JDK**: 11.0.28
- **Maven**: 3.9.11
- **Perl**: 5.36.3
- **Python**: 3.8.5



###### Module Description:

1. Revapi Module:

   - Used to analyze API incompatibility changes between two Java versions.

   - Requires a Maven project with a configured `pom.xml` file.

   - Run the following command in the terminal:

     `mvn initialize revapi:report`

2. Japicc Module: 

   - A tool for detecting API incompatibility changes.

   - Requires Perl to be installed in the environment.

   - Run the following command in the terminal:

     `perl japi-compliance-checker.pl -lib report -report-path japicc_report.html old-version.jar new-version.jar`

3. Jcbjare_all: 

   - A unified integration module that combines all submodules for comprehensive compatibility analysis.

   - Can be executed directly:

     `python jcbjare_all.py`



###### Automated Execution

All of the above modules have been fully automated. You can execute the entire workflow—from incompatibility detection to compatibility trustworthy evaluation—by running the main program: 

`python Main.py`



###### Modifying the Target Versions

To analyze different software versions, update the following configuration in `Main.py`:

```
    properties_to_update = {
    # Old version Maven address
    'old.groupId': 'com.baomidou',
    'old.artifactId': 'mybatis-plus',
    'old.version': '3.3.1',

    # New version Maven address
    'new.groupId': 'com.baomidou',
    'new.artifactId': 'mybatis-plus',
    'new.version': '3.4.2'
    }
```



