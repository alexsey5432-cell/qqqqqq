import zipfile
p="Foxconn_945G7MD_BuildD_Patcher_RU(1).zip"
with zipfile.ZipFile(p) as z:
 print("FILES",z.namelist())
 for n in z.namelist():
  if n.endswith("lh5.py"):
   data=z.read(n).decode("utf-8","replace")
   print("===== FILE",n,"SIZE",len(data),"=====")
   print(data)
