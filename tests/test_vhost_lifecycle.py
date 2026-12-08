import unittest,sys,tempfile,pathlib
from unittest.mock import patch
from fastapi import HTTPException
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'meowhome-ui'))
from app import main as ui
V='<VirtualHost *:80>\nServerName demo.example.com\nDocumentRoot /var/www/demo\n</VirtualHost>\n'
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)
        self.p=patch.object(ui,'VHOST_DIR',str(self.root));self.p.start();self.addCleanup(self.p.stop)
    def runop(self,file,revision,value,response=None):
        with patch.object(ui,'control_request',return_value=response or {'ok':True,'changed':True}) as control,patch.object(ui,'audit_event'):
            ui.vhost_apply_transaction(file,revision,value,'test','test')
        return control
    def test_create_uses_control_proxy(self):
        control=self.runop('demo.conf','new',V)
        control.assert_called_once_with('POST','/v1/vhost-apply',{'file':'demo.conf','revision':'new','content':V},timeout=180)
        self.assertFalse((self.root/'demo.conf').exists())
    def test_failed_control_apply_is_audited_and_reported(self):
        with patch.object(ui,'control_request',return_value={'ok':False,'status':409,'error':'stale'}),patch.object(ui,'audit_event') as audit:
            with self.assertRaises(HTTPException) as ctx:ui.vhost_apply_transaction('demo.conf','new',V,'test','test')
        self.assertEqual(ctx.exception.status_code,409)
        audit.assert_called_once_with('test','test','demo.conf',False)
        self.assertFalse((self.root/'demo.conf').exists())
    def test_delete_uses_control_proxy(self):
        file=self.root/'demo.conf';file.write_text(V);old=ui.vhost_revision(file)
        control=self.runop('demo.conf',old,None)
        control.assert_called_once_with('POST','/v1/vhost-apply',{'file':'demo.conf','revision':old,'content':None},timeout=180)
        self.assertEqual(file.read_text(),V)
    def test_noop_and_stale_revision(self):
        file=self.root/'demo.conf';file.write_text(V);rev=ui.vhost_revision(file)
        self.runop('demo.conf',rev,V)
        self.assertFalse(list(self.root.glob('*.bak.*')))
        file.write_text(V+'# another edit\n')
        with self.assertRaises(HTTPException) as ctx:self.runop('demo.conf',rev,None)
        self.assertEqual(ctx.exception.status_code,409)
    def test_helper_delete_guard(self):
        f=self.root/'helper.conf';f.write_text('# helper\n')
        with self.assertRaises(HTTPException) as ctx:ui.vhosts_delete(file='helper.conf',revision=ui.vhost_revision(f),confirm='helper.conf',user='test',_csrf=None)
        self.assertEqual(ctx.exception.status_code,409)
    def test_new_preview_checks_proposed_hostname(self):
        (self.root/'existing.conf').write_text(V)
        with self.assertRaises(HTTPException) as ctx:
            ui.vhost_preview_context('new.conf',V,'new')
        self.assertEqual(ctx.exception.status_code,409)
    def test_preview_marker_cannot_hide_real_vhost(self):
        (self.root/'__proposed__.conf').write_text(V)
        with self.assertRaises(HTTPException) as ctx:
            ui.site_name_conflicts('demo.example.com',[])
        self.assertEqual(ctx.exception.status_code,409)
    def test_csrf_post_routes(self):
        routes={r.path:r for r in ui.app.routes}
        for path in ['/vhosts/preview','/vhosts/save','/vhosts/delete']:
            self.assertIn(ui.require_csrf,[d.call for d in routes[path].dependant.dependencies])
if __name__=='__main__':unittest.main()
