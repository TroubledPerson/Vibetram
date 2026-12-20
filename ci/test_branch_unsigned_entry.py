import json, pathlib, unittest
from branch_unsigned_entry import BRANCH, MESSAGE, allowed


class BranchUnsigned(unittest.TestCase):
    def test_exact_entry_only(self):
        args = ['push','TroubledPerson/Vibetram',BRANCH,MESSAGE,'a'*40,'a'*40]
        self.assertTrue(allowed(*args))
        for i, value in enumerate(('pull_request','fork/Vibetram','refs/heads/main',
                                    MESSAGE+' extra','invalid','b'*40)):
            bad = args.copy()
            bad[i] = value
            self.assertFalse(allowed(*bad))

    def test_workflow_scope_and_build(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        w = json.loads((root/'.github/workflows/branch-unsigned-android.yml').read_text())
        self.assertEqual(w['on'], {'push': {'branches': [BRANCH.removeprefix('refs/heads/')]}})
        self.assertEqual(w['permissions'], {'contents':'read'})
        self.assertEqual(set(w['jobs']), {'source-checks','lock-diagnostic','unsigned-qualification'})
        for job in w['jobs'].values():
            self.assertEqual(job['permissions'], {'contents':'read'})
            self.assertIn(MESSAGE, job['if'])
            self.assertIs(job['steps'][0]['with']['persist-credentials'], False)
        build = w['jobs']['unsigned-qualification']
        self.assertEqual(build['needs'], ['source-checks','lock-diagnostic'])
        self.assertEqual([step.get('run') for step in build['steps'][1:4]], [
            'python -B ci/provision_rust.py', 'python -B ci/runner_preflight.py --require-qualified',
            'python -B ci/cloud_build.py'])


if __name__ == '__main__':
    unittest.main()
