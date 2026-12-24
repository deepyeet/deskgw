"""D2 live tests against a real Xvfb. Run with DESKGW_X11_TEST=1;
needs Xvfb, xterm, python3-xlib, Pillow. A skip is not a pass."""
import os, subprocess, tempfile, threading, time, unittest

RUN = os.environ.get("DESKGW_X11_TEST") == "1"


@unittest.skipUnless(RUN, "set DESKGW_X11_TEST=1")
class X11LiveTest(unittest.TestCase):
    DISPLAY = ":97"

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="x11test-")
        cls.auth = os.path.join(cls.tmp, "Xauthority")
        subprocess.run(["xauth", "-q", "-f", cls.auth, "add",
                        cls.DISPLAY, ".", "0123456789abcdef" * 2],
                       check=True)
        env = dict(os.environ, XAUTHORITY=cls.auth)
        cls.xvfb = subprocess.Popen(
            ["Xvfb", cls.DISPLAY, "-screen", "0", "1600x1000x24",
             "-nolisten", "tcp", "-auth", cls.auth],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.env = dict(env, DISPLAY=cls.DISPLAY)
        os.environ["XAUTHORITY"] = cls.auth
        for _ in range(100):
            try:
                from Xlib import display as xdisplay
                d = xdisplay.Display(cls.DISPLAY)
                d.close()
                break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("Xvfb did not come up")

    @classmethod
    def tearDownClass(cls):
        cls.xvfb.terminate()

    def adapter(self):
        os.environ["XAUTHORITY"] = self.auth
        from desklib.x11 import X11Adapter, X11Config
        a = X11Adapter(X11Config(self.DISPLAY, 1600, 1000),
                       type_delay_s=0.05)
        a.connect()
        self.addCleanup(a.disconnect)
        return a

    def test_status_screenshot(self):
        a = self.adapter()
        self.assertEqual(a.status(), "ready")
        png = a.screenshot()
        self.assertTrue(png.startswith(b"\x89PNG"))
        self.assertIsNotNone(a.frame_number())

    def test_type_exact_bytes_and_reconnect(self):
        out = os.path.join(self.tmp, "typed.txt")
        term = subprocess.Popen(
            ["xterm", "-geometry", "120x40+0+0", "-e",
             f"cat > {out}"], env=self.env)
        self.addCleanup(term.terminate)
        time.sleep(1.0)
        text = "héllo € 漢字 emoji \U0001F600 symbols !@#$%^&*()"
        for round_no in range(2):  # second round: after reconnect
            a = self.adapter()
            a.click(200, 200)
            a.type_text(text + "\n")
            a.disconnect()
            time.sleep(0.5)
        term.terminate(); term.wait(timeout=5)
        got = open(out, encoding="utf-8").read()
        self.assertEqual(got, (text + "\n") * 2)

    def test_frame_number_same_means_same_pixels(self):
        a = self.adapter()
        seen = {}
        for i in range(50):
            a.click(100 + i, 100)
            n = a.frame_number()
            png = a.screenshot()
            if n in seen:
                self.assertEqual(seen[n], png)
            seen[n] = png

    def test_killed_x_fails_fast(self):
        # Own Xvfb on :98 (M4): killing the class server broke
        # tests that sort after this one.
        auth = os.path.join(self.tmp, "Xauthority98")
        subprocess.run(["xauth", "-q", "-f", auth, "add", ":98", ".",
                        "0123456789abcdef" * 2], check=True)
        env = dict(os.environ, XAUTHORITY=auth)
        xvfb = subprocess.Popen(
            ["Xvfb", ":98", "-screen", "0", "1600x1000x24",
             "-nolisten", "tcp", "-auth", auth],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: xvfb.poll() is None and xvfb.kill())
        os.environ["XAUTHORITY"] = auth
        from desklib.x11 import X11Adapter, X11Config
        a = X11Adapter(X11Config(":98", 1600, 1000), type_delay_s=0.05)
        for _ in range(100):
            try:
                a.connect(); break
            except Exception:
                time.sleep(0.1)
        xvfb.kill(); xvfb.wait(timeout=5)
        t0 = time.monotonic()
        with self.assertRaises(Exception):
            a.screenshot()
        self.assertLess(time.monotonic() - t0, 5)


if __name__ == "__main__":
    unittest.main()
