from lxml import etree
import csv
import pandas as pd
import math


japicc = "./japicc/japicc_report.html"
revapi = "./revapi/target/site/revapi-report.html"
save_file="./report.csv"

print("japicc:...")

with open('{}'.format(japicc), 'r', encoding='utf-8') as file:
    html_content = file.read()

tree = etree.HTML(html_content)

headers = tree.xpath('//body//div[3]//h2//text()')
headers = [i for i in headers if '\xa0' not in i]

with open(save_file, 'w', newline='') as csvfile:
    csv_writer = csv.writer(csvfile)
    csv_writer.writerow(["Metrics", "Severity", "API", "Description"])

if 'Test Info' in headers:
    headers.remove('Test Info')
if 'Test Results' in headers:
    headers.remove('Test Results')
if 'Problem Summary' in headers:
    headers.remove('Problem Summary')

if 'Added Methods ' in headers:
    headers.remove("Added Methods ")
    Added_Methods = tree.xpath("//body//div[3]/h2[text()='Added Methods ']/following-sibling::div"
                               "[following-sibling::h2[text()='{}']]//span/text()[1]".format(headers[0]))
    Added_Methods = [s.replace('/', '.') for s in Added_Methods]
    with open(save_file, 'a+', newline='') as csvfile:
        # with open('report.csv', 'a+', newline='') as csvfile:
        csv_writer = csv.writer(csvfile)
        # csv_writer.writerow(["Type","Severity", "API", "Description"])
        for i in range(len(Added_Methods)):
            # print("Removed Methods",Removed_Methods[i])
            string = Added_Methods[i]
            string = string.split('.')
            string = '.'.join(string[:2])
            # print(string)
            Added_Methods[i] = Added_Methods[i].split(")")[0] + ")"
            Added_Methods[i] = Added_Methods[i].replace(";", '')
            csv_writer.writerow(["java.method.added", "No", Added_Methods[i], "Added Methods"])

if "Removed Methods " in headers:
    headers.remove("Removed Methods ")
    Removed_Methods = tree.xpath("//body//div[3]/h2[text()='Removed Methods ']/following-sibling::div"
                                 "[following-sibling::h2[text()='{}']]//span/text()".format(headers[0]))
    Removed_Methods = [s.replace('/', '.') for s in Removed_Methods]

    with open(save_file, 'a+', newline='') as csvfile:
        csv_writer = csv.writer(csvfile)
        # csv_writer.writerow(["Type","Severity", "API", "Description"])
        for i in range(len(Removed_Methods)):
            # print("Removed Methods",Removed_Methods[i])
            string = Removed_Methods[i]
            string = string.split('.')
            string = '.'.join(string[:2])
            Removed_Methods[i] = Removed_Methods[i].split(")")[0] + ")"
            Removed_Methods[i] = Removed_Methods[i].replace(";", '')
            csv_writer.writerow(["java.method.removed", "High", Removed_Methods[i], "Removed Methods"])

if "Removed Methods " in headers:
    headers.remove("Removed Methods ")

if len(headers) > 1:
    Data_Severity = tree.xpath("//body//div[3]/h2[contains(text(), '{}')]/following-sibling::*"
                               "[self::span[@class='pkg' or @class='section'] or self::div]/text()".format(headers[0]))
    Data_Severity = [i for i in Data_Severity if '\n' != i and ' ' != i]

    Data_Severity = [s.replace('\xa0', '') for s in Data_Severity][:-1]
    strings = Data_Severity[0]
    string = strings.split('.')
    string = '.'.join(string[:2])
    result = []
    a = 0
    for i in range(len(Data_Severity)):
        if string in Data_Severity[i]:
            a = i
        if string not in Data_Severity[i]:
            con = (Data_Severity[a] + '.' + Data_Severity[i])
            result.append(con)
    result = [s.replace(' ', '') for s in result]
    lll = []
    for i in result:
        lll.append([i])
    detail = []

    hang = detail_Data_Severity = tree.xpath(
        "//body//div[3]//h2[contains(text(), '{}')]/following-sibling::span[@class='section']"
        "//span[@class='failed' or @class='passed' or @class='warning']//text()"
        .format(headers[0]))
    hang = [s.replace('\xa0', '') for s in hang]
    hang = [int(i) for i in hang]
    leng_hang = len(hang)

    for i in range(leng_hang):
        hang_list = []
        for j in range(hang[i]):
            detail_Data_Severity = tree.xpath("//body//div[3]//h2[contains(text(), '{}')]/following-sibling::div[{}]"
                                              "//table//tr[{}]//td[1]//text()".format(headers[0], i + 1, j + 2))
            detail_Data_Severity = [z for z in detail_Data_Severity if '\n' != z and ' ' != z]
            detail_Data_Severity = [s.replace('\xa0', '') for s in detail_Data_Severity]
            detail_Data_Severity = ''.join(detail_Data_Severity)
            hang_list.append(detail_Data_Severity)
        detail.append(hang_list)

    with open(save_file, 'a+', newline='') as csvfile:
        csv_writer = csv.writer(csvfile)
        for i in range(len(lll)):
            for j in range(len(detail[i])):
                classes = "Undistributed"
                Severity = '-'
                if ("Abstract method" in detail[i][j]) and ("has been added to this interface" in detail[i][j]):
                    classes = "java.method.addedToInterface"
                    Severity = 'High'
                    continue

                elif ("Abstract method" in detail[i][j]) and ("has been added to this class" in detail[i][j]):
                    classes = "java.method.abstractMethodAdded"
                    Severity = 'High'

                elif ("Abstract method" in detail[i][j]) and ("has been removed from this class" in detail[i][j]):
                    classes = "java.class.abstractMethodRemoved"
                    Severity = 'High'

                elif ("Abstract method" in detail[i][j]) and ("has been removed from this interface" in detail[i][j]):
                    classes = "java.interface.abstractMethodRemoved"
                    Severity = 'High'

                elif ("Added" in detail[i][j]) and ("exception thrown" in detail[i][j]):
                    classes = "java.method.exception.runtimeAdded"
                    Severity = 'Medium'
                    continue

                elif "Added super-interface" in detail[i][j]:
                    classes = "java.superInterface.added"
                    Severity = 'High'

                elif "Removed super-interface" in detail[i][j]:
                    classes = "java.class.superInterfaceRemoved"
                    Severity = 'High'

                elif ("Field" in detail[i][j]) and ("has been added to this class" in detail[i][j]):
                    classes = "java.class.fieldAdded"
                    Severity = 'Low'

                elif ("Field" in detail[i][j]) and ("became static" in detail[i][j]):
                    classes = "java.field.nowStatic"
                    Severity = 'No'

                elif ("Field" in detail[i][j]) and ("became final" in detail[i][j]):
                    classes = "java.field.nowFinal"
                    Severity = 'Medium'
                    continue

                elif ("Field" in detail[i][j]) and ("became non-final" in detail[i][j]):
                    classes = "java.field.noLongerFinal"
                    Severity = 'No'

                elif ("Method" in detail[i][j]) and ("became default" in detail[i][j]):
                    classes = "java.method.nowDefault"
                    Severity = 'No'
                elif (("Abstract method" in detail[i][j]) and ("became non-abstract" in detail[i][j])) or \
                        ("Method became non-abstract" in detail[i][j]):
                    classes = "java.method.noLongerAbstract"
                    Severity = 'No'

                elif ("Removed" in detail[i][j]) and ("exception thrown" in detail[i][j]):
                    classes = "java.method.exception.checkedRemoved"
                    Severity = 'Medium'
                    continue

                elif "Superclass has been changed from" in detail[i][j]:
                    classes = "java.class.superTypeTypeParametersChanged"
                    Severity = 'Low'
                    continue
                    #

                elif ("Type of field" in detail[i][j]) and ("has been changed from" in detail[i][j]):
                    classes = "java.method.fieldTypeParameterChanged"
                    Severity = 'High'

                elif ("Type of parameter" in detail[i][j]) and ("has been changed from" in detail[i][j]):
                    classes = "java.method.parameterTypeParameterChanged"
                    Severity = 'Medium'


                elif ("Added abstract super-class" in detail[i][j]):
                    classes = "java.abstractclass.superAbstractClassAdded"
                    Severity = "High"

                elif ("Added super-class" in detail[i][j]):
                    classes = "java.superClass.added"
                    Severity = "Low"

                elif "Return value type has been changed from" in detail[i][j]:
                    classes = "java.method.returnTypeChanged"
                    Severity = 'Medium'
                    continue

                elif ("Field" in detail[i][j]) and ("of type" in detail[i][j]) and (
                        "has been removed from this class" in detail[i][j]):
                    classes = "java.field.removed"
                    Severity = 'High'
                    continue
                elif ("Field" in detail[i][j]) and ("of type" in detail[i][j]) and (
                        "has been removed from this interface" in detail[i][j]):
                    classes = "java.field.removed"
                    Severity = 'High'
                    # continue

                elif "This class has been removed" in detail[i][j]:
                    classes = "java.class.removed"
                    Severity = 'High'
                    continue

                elif ("Access level has been changed from public to" in detail[i][j]) or \
                        ("Access level has been changed from protected to private" in detail[i][j]):
                    classes = "java.method.visibilityReduced"
                    Severity = 'High'
                    continue

                elif (("Access level of field" in detail[i][j]) and (
                        "has been changed from protected to private" in detail[i][j])) \
                        or (("Access level of field" in detail[i][j]) and (
                        "has been changed from public to private" in detail[i][j])):
                    classes = "java.field.visibilityReduced"
                    Severity = 'High'
                    continue

                elif ("Field" in detail[i][j]) and ("of type" in detail[i][j]) and (
                        "with the compile-time constant value" in detail[i][j]) and (
                        "has been removed from this" in detail[i][j]):
                    classes = "java.field.removedWithConstant"
                    Severity = 'High'
                    continue

                elif "Method became final" in detail[i][j]:
                    classes = "java.method.nowFinal"
                    Severity = 'Medium'
                    continue

                elif ("Field" in detail[i][j]) and ("has been renamed to" in detail[i][j]):
                    classes = "java.field.renamed"
                    Severity = 'High'

                elif "Removed super-class" in detail[i][j]:
                    classes = "java.superClass.removed"
                    Severity = 'Medium'

                elif "This interface has been removed" in detail[i][j]:
                    classes = "java.interface.removed"
                    Severity = 'High'
                elif "This class became final" in detail[i][j]:
                    classes = 'java.class.nowFinal'
                    Severity = 'High'
                    continue

                elif "Method became abstract" in detail[i][j]:
                    classes = 'java.method.nowAbstract'
                    Severity = 'High'
                    continue

                elif "Method became non-default" in detail[i][j]:
                    classes = 'java.method.noLongerDefault'
                    Severity = 'High'
                    continue



                elif ("This interface became" in detail[i][j]) and ("generic" in detail[i][j]):
                    classes = "java.interface.nowGeneric"
                    Severity = 'No'

                elif "Method became non-static" in detail[i][j]:
                    classes = "java.method.noLongerStatic"
                    Severity = 'High'
                    continue

                elif "This annotation type has been removed" in detail[i][j]:
                    classes = "java.annotation.removed"
                    Severity = 'Medium'
                    continue

                elif "Method became static" in detail[i][j]:
                    classes = "java.method.nowStatic"
                    Severity = 'Low'

                elif ("This class became" in detail[i][j]) and ("generic" in detail[i][j]):
                    classes = "java.class.nowGeneric"
                    Severity = 'No'

                elif ("This class became" in detail[i][j]) and ("interface" in detail[i][j]):
                    classes = "java.class.nowInterface"
                    Severity = 'High'

                elif ("This class became" in detail[i][j]) and ("raw" in detail[i][j]):
                    classes = "java.class.nowRaw"
                    Severity = 'Medium'

                elif ("This interface became" in detail[i][j]) and ("raw" in detail[i][j]):
                    classes = "java.interface.nowRaw"
                    Severity = 'Medium'

                elif ("Field" in detail[i][j]) and ("has been added to this interface" in detail[i][j]):
                    classes = "java.interface.fieldAdded"
                    Severity = 'Low'

                elif ("Changed type of the element" in detail[i][j]) and ("in this annotation type" in detail[i][j]):
                    classes = "java.annotation.elementTypeChanged"
                    Severity = 'Medium'

                csv_writer.writerow([classes, Severity, lll[i][0], detail[i][j]])

                if classes == "Undistributed":
                    print("Please note: Japicc has unallocated compatibility issue types, please expand the measurement metrics")

print("japicc complete")

print("revapi...")

with open('{}'.format(revapi), 'r', encoding='utf-8') as file:
    html_content = file.read()
tree = etree.HTML(html_content)
elements = tree.xpath('//section//section//h3//text()')

if len(elements) == 0:
    print("no Compatibility issues")

java_changes = [
    "java.class.nonPublicPartOfAPI",
    "java.field.constantValueChanged",
    "java.method.added",
    "java.method.abstractMethodAdded",
    "java.method.addedToInterface",
    "java.method.exception.runtimeAdded",
    "java.method.exception.checkedRemoved",
    "java.class.superTypeTypeParametersChanged",
    "java.method.returnTypeChanged",
    "java.field.removed",
    "java.field.removedWithConstant",
    "java.class.removed",
    "java.method.visibilityReduced",
    "java.field.visibilityReduced",
    "java.method.nowFinal",
    "java.method.parameterTypeParameterChanged",
    "java.method.removed",
    "java.field.nowFinal",
    "java.field.noLongerFinal",
    "java.field.nowStatic",
    "java.method.noLongerAbstract",
    "java.method.nowDefault",
    "java.class.nowFinal",
    "java.method.nowAbstract",
    "java.method.noLongerDefault",
    "java.class.fieldAdded",
    "java.interface.abstractMethodRemoved",
    "java.class.abstractMethodRemoved",
    "java.superInterface.added",
    "java.class.superInterfaceRemoved",
    "java.method.fieldTypeParameterChanged",
    "java.field.renamed",
    "java.interface.removed",
    "java.abstractclass.superAbstractClassAdded",
    "java.superClass.removed",
    "java.superClass.added",
    "java.field.visibilityIncreased",
    "java.method.visibilityIncreased",
    "java.method.parameterTypeChanged",
    "java.method.numberOfParametersChanged",
    "java.field.typeChanged",
    "java.class.noLongerImplementsInterface",
    "java.class.noLongerInheritsFromClass",
    "java.field.enumConstantOrderChanged",
    "java.method.exception.checkedAdded",
    "java.method.finalMethodAddedToNonFinalClass",
    "java.class.nonFinalClassInheritsFromNewClass",
    "java.method.returnTypeTypeParametersChanged",
    "java.generics.formalTypeParameterAdded",
    "java.generics.elementNowParameterized",
    "java.field.noLongerConstant",
    "java.field.serialVersionUIDUnchanged",
    "java.missing.oldClass",
    "java.method.noLongerStatic",
    "java.generics.formalTypeParameterRemoved",
    "java.annotation.removed",
    "java.generics.formalTypeParameterChanged",
    "java.missing.newClass",
    "java.missing.oldSuperType",
    "java.class.externalClassExposedInAPI",
    "java.field.nowConstant",
    "java.class.kindChanged",
    "java.annotation.added",
    "java.class.defaultSerializationChanged",
    "java.annotation.attributeValueChanged",

]
#
labels = [
    "High",
    "High",
    "No",
    "High",
    "High",
    "Medium",
    "Medium",
    "Low",
    "Medium",
    "High",
    "High",
    "High",
    "High",
    "High",
    "Medium",
    "Medium",
    "High",
    "Medium",
    "No",
    "No",
    "No",
    "No",
    "High",
    "High",
    "High",
    "Low",
    "High",
    "High",
    "High",
    "High",
    "High",
    "High",
    "High",
    "High",
    "Medium",
    "Low",
    "No",
    "Medium",
    "Medium",
    "High",
    "High",
    "High",
    "High",
    "Medium",
    "High",
    "Medium",
    "Medium",
    "High",
    "High",
    "Medium",
    "High",
    "Medium",
    "Medium",
    "High",
    "High",
    "Medium",
    "High",
    "Medium",
    "Medium",
    "Medium",
    "Medium",
    "High",
    "Medium",
    "High",
    "Medium",

]

if 'Breaking Changes' in elements:
    Breaking_Changes_Source_lables = tree.xpath('//section//section[{}]//section//h4//text()'.
                                                format(elements.index('Breaking Changes') + 1))
    if 'Source' in Breaking_Changes_Source_lables:
        Breaking_Changes_Source = tree.xpath('//section//section[{}]//section[{}]//text()'.
                                             format(elements.index('Breaking Changes') + 1,
                                                    Breaking_Changes_Source_lables.index('Source') + 1))[14:]
        Breaking_Changes_source = [i for i in Breaking_Changes_Source if i != '\n']
        for i in range(1, len(Breaking_Changes_source), 3):
            if string in Breaking_Changes_source[i]:
                index = Breaking_Changes_source[i].find(string)
                Breaking_Changes_source[i] = Breaking_Changes_source[i][index:]

        with open(save_file, 'a+', newline='') as csvfile:
            # with open('report.csv', 'a+', newline='') as csvfile:
            csvwriter = csv.writer(csvfile)
            for i in range(0, len(Breaking_Changes_source), 3):
                if "java.method.removed" not in Breaking_Changes_source[i:i + 3]:
                    if "java.method.abstractMethodAdded" in Breaking_Changes_source[i:i + 3]:
                        continue
                    if Breaking_Changes_source[i] not in java_changes:
                        print(Breaking_Changes_source[i], 'Breaking_Changes_source:not in java_changes')
                        print("Please note: revapi has unassigned compatibility issue types, please expand the metrics")
                        sss = "-"
                    if Breaking_Changes_source[i] in java_changes:
                        index = java_changes.index(Breaking_Changes_source[i])
                        sss = labels[index]

                    csvwriter.writerow([Breaking_Changes_source[i], sss, Breaking_Changes_source[i + 1],
                                        Breaking_Changes_source[i + 2]])

    if 'Semantic' in Breaking_Changes_Source_lables:
        Breaking_Changes_Semantic = tree.xpath('//section//section[{}]//section[{}]//text()'.
                                               format(elements.index('Breaking Changes') + 1,
                                                      Breaking_Changes_Source_lables.index('Semantic') + 1))[14:]
        Breaking_Changes_Semantic = [i for i in Breaking_Changes_Semantic if i != '\n']
        for i in range(1, len(Breaking_Changes_Semantic), 3):
            if string in Breaking_Changes_Semantic[i]:
                index = Breaking_Changes_Semantic[i].find(string)
                Breaking_Changes_Semantic[i] = Breaking_Changes_Semantic[i][index:]

        with open(save_file, 'a+', newline='') as csvfile:
            csvwriter = csv.writer(csvfile)
            for i in range(0, len(Breaking_Changes_Semantic), 3):
                if Breaking_Changes_Semantic[i] not in java_changes:
                    print(Breaking_Changes_Semantic[i], 'Breaking_Changes_Semantic:not in java_changes')
                    print("Please note: revapi has unassigned compatibility issue types, please expand the metrics")
                    sss = "-"
                if Breaking_Changes_Semantic[i] in java_changes:
                    index = java_changes.index(Breaking_Changes_Semantic[i])
                    sss = labels[index]
                csvwriter.writerow([Breaking_Changes_Semantic[i], sss, Breaking_Changes_Semantic[i + 1],
                                    Breaking_Changes_Semantic[i + 2]])

# -----------Potentially_Breaking_Changes----------------
if 'Potentially Breaking Changes' in elements:
    Potentially_Breaking_Changes_lable = tree.xpath('//section//section[{}]//section//h4//text()'.
                                                    format(elements.index('Potentially Breaking Changes') + 1))

    if 'Source' in Potentially_Breaking_Changes_lable:
        Potentially_Breaking_Changes_source = tree.xpath('//section//section[{}]//section[{}]//text()'.
                                                         format(elements.index('Potentially Breaking Changes') + 1,
                                                                Potentially_Breaking_Changes_lable.index(
                                                                    'Source') + 1))[14:]
        Potentially_Breaking_Changes_source = [i for i in Potentially_Breaking_Changes_source if i != '\n']
        for i in range(1, len(Potentially_Breaking_Changes_source), 3):
            if string in Potentially_Breaking_Changes_source[i]:
                index = Potentially_Breaking_Changes_source[i].find(string)
                Potentially_Breaking_Changes_source[i] = Potentially_Breaking_Changes_source[i][index:]

        with open(save_file, 'a+', newline='') as csvfile:
            # with open('report.csv', 'a+', newline='') as csvfile:
            csvwriter = csv.writer(csvfile)
            for i in range(0, len(Potentially_Breaking_Changes_source), 3):

                if Potentially_Breaking_Changes_source[i] not in java_changes:
                    sss2 = "-"
                    print(Potentially_Breaking_Changes_source[i],
                          "Potentially_Breaking_Changes_source:not in java_changes")
                    print("Please note: revapi has unassigned compatibility issue types, please expand the metrics")

                if Potentially_Breaking_Changes_source[i] in java_changes:
                    index2 = java_changes.index(Potentially_Breaking_Changes_source[i])
                    sss2 = labels[index2]
                csvwriter.writerow(
                    [Potentially_Breaking_Changes_source[i], sss2, Potentially_Breaking_Changes_source[i + 1],
                     Potentially_Breaking_Changes_source[i + 2]])

    # --------------Potentially_Breaking_Changes_Semantic-----------
    if 'Semantic' in Potentially_Breaking_Changes_lable:
        Potentially_Breaking_Changes_Semantic = tree.xpath('//section//section[{}]//section[{}]//text()'.
                                                           format(elements.index('Potentially Breaking Changes') + 1,
                                                                  Potentially_Breaking_Changes_lable.index(
                                                                      'Semantic') + 1))[14:]
        Potentially_Breaking_Changes_Semantic = [i for i in Potentially_Breaking_Changes_Semantic if i != '\n']

        for i in range(1, len(Potentially_Breaking_Changes_Semantic), 3):
            if string in Potentially_Breaking_Changes_Semantic[i]:
                index = Potentially_Breaking_Changes_Semantic[i].find(string)
                Potentially_Breaking_Changes_Semantic[i] = Potentially_Breaking_Changes_Semantic[i][index:]

        with open(save_file, 'a+', newline='') as csvfile:
            # with open('report.csv', 'a+', newline='') as csvfile:
            csvwriter = csv.writer(csvfile)
            for i in range(0, len(Potentially_Breaking_Changes_Semantic), 3):
                if ("java.method.addedToInterface" not in Potentially_Breaking_Changes_Semantic[i:i + 3]):
                    if "java.field.removedWithConstant" in Potentially_Breaking_Changes_Semantic[i:i + 3]:
                        continue
                    if Potentially_Breaking_Changes_Semantic[i] not in java_changes:
                        sss3 = "-"
                        print(Potentially_Breaking_Changes_Semantic[i],
                              'Potentially_Breaking_Changes_Semantic:not in java_changes')
                        print("Please note: revapi has unassigned compatibility issue types, please expand the metrics")

                    if Potentially_Breaking_Changes_Semantic[i] in java_changes:
                        index3 = java_changes.index(Potentially_Breaking_Changes_Semantic[i])
                        sss3 = labels[index3]
                        csvwriter.writerow([Potentially_Breaking_Changes_Semantic[i], sss3,
                                            Potentially_Breaking_Changes_Semantic[i + 1],
                                            Potentially_Breaking_Changes_Semantic[i + 2]])
print("revapi complete")
print("The complete testing report is saved in {}".format(save_file))

e=math.e
print("Analysis completed, start measuring")

file_path = save_file
df = pd.read_csv(file_path)
counts = df['Severity'].value_counts()
counts_dict = counts.to_dict()
High=Medium=Low=No=0

for key, value in counts_dict.items():
    if key=='High':
        High=value
    if key == 'Medium':
        Medium=value
    if key == 'Low':
        Low=value
    if key == 'No':
        No=value

num_list=[High,Medium,Low,No]
risk_level=[0.9,0.7,0.4,0.1]

print("-------------------")
print("High,Medium,Low,No times")
print(num_list)
t=temp=T=0
for i in range(len(risk_level)):
    temp = -(risk_level[i] / sum(risk_level)) * (math.log10(num_list[i] + 1))
    t=t+temp
T=e**(t)

print("-----------------")
print("T:")
T=round(T,3)
print(T)
print("---------------------")
num_list=[High,Medium,Low,No]
d=[]

if T!=1.0:
    d1=(High+Medium+Low)/sum(num_list)

    dh=High/sum(num_list)
    dm=Medium/sum(num_list)
    dl=Low/sum(num_list)
    dn=No/sum(num_list)
    d.append(round(dh,3))
    d.append(round(dm,3))
    d.append(round(dl,3))
    d.append(round(dn,3))

    first_column_data=num_list
    second_column_data=T
    print("High、Medium、Low、No Change density")
    print(d)
    third_column_data=d
    v1 = "V"
    v2 = "IV"
    v3 = "III"
    v4 = "II"
    v5 = "I"
    print("---------------------")
    print("Level:")

    if second_column_data >= 0.9 and third_column_data[0] == 0 and third_column_data[1] == 0 and third_column_data[2] <= 0.4:
        print(v1)
    elif (second_column_data >= 0.7 and second_column_data < 0.9 and third_column_data[0] == 0
          and third_column_data[1] <= 0.4 and third_column_data[2] <= 0.7) or \
            (second_column_data >= 0.9 and not (second_column_data >= 0.9 and third_column_data[0] == 0 and
                                                third_column_data[1] == 0 and third_column_data[2] <= 0.4)):
        print(v2)

    elif (second_column_data >= 0.4 and second_column_data < 0.7 and third_column_data[0] <= 0.4
          and third_column_data[1] < 0.7) or \
            (second_column_data >= 0.7 and not (second_column_data >= 0.7 and second_column_data < 0.9 and
                                                third_column_data[0] == 0 and third_column_data[1] <= 0.4 and
                                                third_column_data[2] <= 0.7)):
        print(v3)

    elif (second_column_data >= 0.2 and second_column_data < 0.4 and
          third_column_data[0] < 0.7) or (second_column_data >= 0.4 and not
    (second_column_data >= 0.4 and second_column_data < 0.7 and third_column_data[0] <= 0.4 and third_column_data[1] < 0.7)):
        print(v4)

    elif second_column_data < 0.2 or \
            (second_column_data >= 0.2 and not (second_column_data >= 0.2 and second_column_data < 0.4
                                                and third_column_data[0] >= 0.4 and third_column_data[0] < 0.7)):
        print(v5)
    else:
        print("no")

if T==1.0:
    print("High、Medium、Low、No Change density:")
    if(sum(num_list)==0):
        print("0.0,0.0,0.0,0.0")
    else:
        d = []
        dh = High / sum(num_list)
        dm = Medium / sum(num_list)
        dl = Low / sum(num_list)
        dn = No / sum(num_list)
        d.append(round(dh, 3))
        d.append(round(dm, 3))
        d.append(round(dl, 3))
        d.append(round(dn, 3))
        print(d)
    print("Level: ")
    print("V")
