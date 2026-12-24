import os,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from desklib import PolicyError
from desklib.imaging import crop_png, diff_fraction, parse_region, png_size, validate_region
PNG=b"\x89PNG\r\n\x1a\n"+b"\x00"*8+(1600).to_bytes(4,"big")+(1000).to_bytes(4,"big")
class T(unittest.TestCase):
    def test_imaging(self):
        self.assertEqual(png_size(PNG),(1600,1000)); self.assertEqual(diff_fraction(PNG,PNG),0)
        self.assertEqual(validate_region([0,0,10,10],1600,1000),(0,0,10,10))
        with self.assertRaises(PolicyError): validate_region([1590,0,20,10],1600,1000)
if __name__=="__main__": unittest.main()

class CropTest(unittest.TestCase):
    def test_crop(self):
        from PIL import Image; import io
        b=io.BytesIO(); Image.new("RGB",(64,48)).save(b,format="PNG")
        self.assertEqual(png_size(crop_png(b.getvalue(),parse_region("1,2,10,5"))),(10,5))
        with self.assertRaises(PolicyError): crop_png(b.getvalue(),(60,40,10,10))
        with self.assertRaises(PolicyError): parse_region("1,2,3")
