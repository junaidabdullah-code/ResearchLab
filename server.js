'use strict';

const dns = require("node:dns");
dns.setServers(["1.1.1.1", "8.8.8.8"]);

const dotenv = require('dotenv');
dotenv.config();

const path = require('path');
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const mongoose = require('mongoose');
const { marked } = require('marked');
const sanitize = require('sanitize-html');
const app = express();

// ─── FIX 1: robust connect-mongo import across all versions ─────────────────
const connectMongo = require("connect-mongo");
const MongoStore = connectMongo.MongoStore || connectMongo.default || connectMongo;

// ─── FIX 2: single source of truth for connection string ────────────────────
const MONGO_URI = process.env.MONGO_URI;
if (!MONGO_URI) {
    console.error("MONGO_URI is not set in .env");
    process.exit(1);
}

app.set("trust proxy", 1);

mongoose.connect(MONGO_URI)
    .then(() => console.log('MongoDB connected'))
    .catch(err => {
        console.error('MongoDB connection error:', err);
        process.exit(1);
    });

const UserSchema = new mongoose.Schema({
    name: { type: String, required: true, unique: true },
    email: {
        type: String,
        required: true,
        unique: true,
        lowercase: true,
        trim: true,
        index: true,
    },
    // ─── FIX 5: hide password by default ─────────────────────────────────
    password: { type: String, required: true, select: false },
    createdAt: { type: Date, default: Date.now }
});

UserSchema.pre('save', async function () {
    if (!this.isModified('password')) return;
    const salt = await bcrypt.genSalt(10);
    this.password = await bcrypt.hash(this.password, salt);
});

// ─── FIX 4: define comparePassword (was called but missing) ─────────────────
UserSchema.methods.comparePassword = function (candidate) {
    return bcrypt.compare(candidate, this.password);
};

const User = mongoose.model('User', UserSchema);

app.use(
    session({
        secret: process.env.SESSION_SECRET || "change-me-in-prod",
        resave: false,
        saveUninitialized: false,
        store: MongoStore.create({
            mongoUrl: MONGO_URI,          // FIX: was MONGODB_URI (wrong name)
            collectionName: "sessions",
            ttl: 14 * 24 * 60 * 60,       // 14 days
        }),
        cookie: {
            httpOnly: true,
            secure: process.env.NODE_ENV === "production",
            sameSite: "lax",
            maxAge: 365 * 1000 * 60 * 60 * 24,
        },
    })
);

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

app.use(async (req, res, next) => {
    const u = req.session.userId ? await User.findById(req.session.userId) : null;
    res.locals.user = u ? u.name : null;
    next();
});

app.get('/', async (req, res) => {
    if (!req.session.userId) return res.redirect('/signup');
    try {
        const user = await User.findById(req.session.userId);
        if (!user) {
            // Session points to a user that no longer exists — clean it up
            req.session.destroy(() => { });
            return res.redirect('/signup');
        }
        res.render('index', { title: 'Home', user: user.name });
    } catch (err) {
        console.error('Home route error:', err);
        res.status(500).send('Something went wrong');
    }
});

app.get('/signup', (req, res) => {
    if (req.session.userId) return res.redirect("/");
    res.render('signup', { title: 'Signup' });
});

app.get('/login', (req, res) => {
    if (req.session.userId) return res.redirect("/");
    res.render('login', { title: 'Login' });
});

app.get('/terms', (req, res) => {
    res.render('terms', { title: 'Terms' })
});
app.get('/privacy', (req, res) => {
    res.render('privacy', { title: 'Privacy' })
});


// ─── Markdown ───
const clean = md => sanitize(marked.parse(md, { gfm: true, breaks: true }), {
    allowedTags: sanitize.defaults.allowedTags.concat(['img', 'del', 'input', 'details', 'summary']),
    allowedAttributes: { ...sanitize.defaults.allowedAttributes, img: ['src', 'alt', 'title', 'width', 'height'],
        input: ['type', 'checked', 'disabled'], code: ['class'], th: ['align'], td: ['align'] },
    allowedSchemes: ['http', 'https', 'mailto'],
    exclusiveFilter: f => f.tag === 'input' && f.attribs.type !== 'checkbox',
});

// Adds heading anchors, scrollable tables, lazy images, safe external links and the article stylesheet
function render(md) {
    const used = {};
    const html = clean(md)
        .replace(/<h([1-4])>([\s\S]*?)<\/h\1>/g, (m, level, inner) => {
            const slug = inner.replace(/<[^>]+>|&[#\w]+;/g, '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-|-$/g, '') || 'section';
            used[slug] = (used[slug] || 0) + 1;
            return `<h${level} id="${slug}${used[slug] > 1 ? '-' + used[slug] : ''}">${inner}</h${level}>`;
        })
        .replace(/<table>/g, '<div class="table-wrap"><table>').replace(/<\/table>/g, '</table></div>')
        .replace(/<img /g, '<img loading="lazy" ')
        .replace(/<a href="http/g, '<a target="_blank" rel="noopener noreferrer" href="http');
    return `<link rel="stylesheet" href="/article.css">${html}`;
}

const ARTICLE_CSS = `
html { scroll-behavior: smooth; }
.md.md { font-size: 1.08rem; line-height: 1.85; color: #1f3f3c; overflow-wrap: break-word; }
.md.md h1, .md.md h2, .md.md h3, .md.md h4 { color: #0b2b29; line-height: 1.3; margin: 2em 0 .7em; scroll-margin-top: 90px; }
.md.md h1 { font-size: clamp(1.8rem, 4vw, 2.4rem); padding-bottom: .4em; border-bottom: 3px solid #14b8a6; }
.md.md h2 { font-size: clamp(1.4rem, 3vw, 1.8rem); padding: .35em .7em; border-left: 5px solid #0d9488; background: linear-gradient(90deg, #ccfbf1, transparent); border-radius: 4px; }
.md.md h3 { font-size: 1.25rem; color: #0f766e; }
.md.md p { margin: 0 0 1.2em; }
.md.md a { color: #0f766e; text-decoration: underline; text-underline-offset: 3px; }
.md.md a:hover { background: #ccfbf1; }
.md.md strong { color: #134e4a; }
.md.md li { margin: .4em 0; }
.md.md li::marker { color: #0d9488; font-weight: 700; }
.md.md blockquote { margin: 1.8em 0; padding: 1em 1.4em; background: #f0fdfa; border: 0; border-left: 5px solid #14b8a6; border-radius: 4px; font-style: italic; }
.md.md blockquote p:last-child { margin: 0; }
.md.md img { display: block; max-width: 100%; height: auto; margin: 2em auto; border-radius: 4px; box-shadow: 0 8px 28px rgba(15,118,110,.18); }
.md.md .table-wrap { overflow-x: auto; margin: 1.8em 0; border: 1px solid #cdeae6; border-radius: 4px; }
.md.md table { display: table; width: 100%; margin: 0; border-collapse: collapse; font-size: .95rem; }
.md.md th { background: #0f766e; color: #fff; text-align: left; }
.md.md th, .md.md td { border: 0; border-bottom: 1px solid #cdeae6; padding: 12px 14px; }
.md.md tbody tr:nth-child(even) { background: #f0fdfa; }
.md.md code { background: #ccfbf1; padding: 2px 6px; border-radius: 4px; font-size: .9em; }
.md.md pre { background: #042f2e; color: #ccfbf1; padding: 18px; border-radius: 4px; overflow-x: auto; }
.md.md pre code { background: none; color: inherit; padding: 0; }
.md.md hr { border: 0; height: 2px; margin: 3em auto; background: linear-gradient(90deg, transparent, #14b8a6, transparent); }
.md.md input[type=checkbox] { accent-color: #0d9488; margin-right: 6px; }
`;
app.get('/article.css', (req, res) => res.type('text/css').send(ARTICLE_CSS));

app.locals.plain = md => sanitize(marked.parse(md), { allowedTags: [], allowedAttributes: {} }).trim().slice(0, 180);

// ─── Blog ───────────────────────────────────────────────────────────────────

const Post = mongoose.model('Post', new mongoose.Schema({
    author: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    title: { type: String, required: true, trim: true, maxlength: 120 },
    content: { type: String, default: '' },
    category: { type: String, default: '' },
    tags: [String],
    status: { type: String, enum: ['draft', 'published'], default: 'draft' },
    views: { type: Number, default: 0 },
}, { timestamps: true }));

const auth = (req, res, next) => res.locals.user ? next() : res.redirect('/login');
const validId = id => mongoose.isValidObjectId(id);
const own = req => validId(req.params.id) ? { _id: req.params.id, author: req.session.userId } : { _id: null };
const missing = res => res.status(404).render('404', { title: 'Page Not Found' });

function fields(body) {
    let tags = [];
    try { tags = JSON.parse(body.tags || '[]'); } catch { }
    return {
        title: String(body.title || '').trim(),
        content: String(body.content || ''),
        category: String(body.category || ''),
        tags: [].concat(tags).map(t => String(t).replace(/[^\p{L}\p{N} _-]/gu, '').slice(0, 30)).filter(Boolean).slice(0, 10),
        status: body.status === 'published' ? 'published' : 'draft',
    };
}

async function save(req, res, post) {
    post.set(fields(req.body));
    if (post.title.length < 3) return res.status(400).json({ success: false, error: 'Title must be at least 3 characters' });
    if (post.status === 'published' && !post.content.trim()) return res.status(400).json({ success: false, error: 'Please write some content' });
    await post.save();
    res.json({ success: true, id: post.id, redirect: post.status === 'published' ? `/blog/${post.id}` : '/dashboard' });
}

app.get('/new/blog', auth, (req, res) => res.render('new-blog', { title: 'Write a Blog', post: null }));
app.post('/blog/preview', auth, (req, res) => res.json({ html: render(String(req.body.content || '')) }));
app.post('/blog/create', auth, (req, res) => save(req, res, new Post({ author: req.session.userId })));
app.get('/blog/:id/edit', auth, async (req, res) => {
    const post = await Post.findOne(own(req));
    post ? res.render('new-blog', { title: 'Edit Blog', post }) : missing(res);
});
app.post('/blog/:id/edit', auth, async (req, res) => {
    const post = await Post.findOne(own(req));
    post ? save(req, res, post) : missing(res);
});
app.post('/blog/:id/delete', auth, async (req, res) => {
    await Post.deleteOne(own(req));
    res.redirect('/dashboard');
});

async function visible(req) {
    if (!validId(req.params.id)) return null;
    const post = await Post.findById(req.params.id).populate('author', 'name');
    return post && (post.status === 'published' || post.author?.id === req.session.userId) ? post : null;
}
app.get('/blog/:id', async (req, res) => {
    const post = await visible(req);
    if (!post) return missing(res);
    if (post.status === 'published') await Post.updateOne({ _id: post._id }, { $inc: { views: 1 } }, { timestamps: false });
    res.render('blog', { title: post.title, post, html: render(post.content) });
});
app.get('/blog', (req, res) => res.redirect('/results'));

app.get('/results', async (req, res) => {
    const q = String(req.query.q || '').trim().slice(0, 100);
    const rx = new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i');
    const posts = await Post.find({ status: 'published', $or: [{ title: rx }, { content: rx }, { tags: rx }] })
        .sort({ createdAt: -1 }).limit(30).populate('author', 'name');
    res.render('results', { title: 'Results', q, posts });
});

app.get('/dashboard', auth, async (req, res) => {
    const me = await User.findById(req.session.userId);
    const all = await Post.find({ author: me._id }).sort({ updatedAt: -1 });
    const filter = ['published', 'draft'].includes(req.query.status) ? req.query.status : '';
    res.render('dashboard', { title: 'Dashboard', me, all, posts: all.filter(p => !filter || p.status === filter) });
});

app.post("/auth/signup", async (req, res) => {
    const { name, email, password } = req.body;

    try {
        if (!name || !email || !password) {
            return res.status(400).json({ success: false, error: "All fields are required" });
        }
        if (password.length < 8) {
            return res.status(400).json({ success: false, error: "Password must be at least 8 characters" });
        }

        const UserName = name.trim();
        const UserEmail = email.trim().toLowerCase();

        if (UserName.length < 2) {
            return res.status(400).json({ success: false, error: "Name must be at least 2 characters" });
        }
        if (!/^\S+@\S+\.\S+$/.test(UserEmail)) {
            return res.status(400).json({ success: false, error: "Please enter a valid email" });
        }

        const existing = await User.findOne({
            $or: [{ email: UserEmail }, { name: UserName }],
        });

        if (existing) {
            if (existing.email === UserEmail) {
                return res.status(400).json({ success: false, error: "An account with this email already exists" });
            }
            return res.status(400).json({ success: false, error: "This name is already taken" });
        }

        const user = await User.create({ name: UserName, email: UserEmail, password });

        await new Promise((ok, no) => req.session.regenerate(e => e ? no(e) : ok()));
        req.session.userId = user._id.toString();
        if (req.path === '/auth/login' && !req.body.remember) req.session.cookie.expires = false;

        return res.redirect("/");
    } catch (err) {
        console.error("Signup error:", err);
        return res.status(500).json({ success: false, error: "Something went wrong" });
    }
});

app.post("/auth/login", async (req, res) => {
    const { email, password } = req.body;

    try {
        if (!email || !password) {
            return res.status(400).json({ success: false, error: "Email and password are required" });
        }

        const cleanEmail = email.trim().toLowerCase();
        if (!/^\S+@\S+\.\S+$/.test(cleanEmail)) {
            return res.status(400).json({ success: false, error: "Please enter a valid email" });
        }

        const user = await User.findOne({ email: cleanEmail }).select("+password");
        if (!user) return res.status(400).json({ success: false, error: "Invalid email or password" });

        const match = await user.comparePassword(password);
        if (!match) return res.status(400).json({ success: false, error: "Invalid email or password" });

        await new Promise((ok, no) => req.session.regenerate(e => e ? no(e) : ok()));
        req.session.userId = user._id.toString();
        if (req.path === '/auth/login' && !req.body.remember) req.session.cookie.expires = false;

        return res.redirect("/");
    } catch (err) {
        console.error("Login error:", err);
        return res.status(500).json({ success: false, error: "Something went wrong" });
    }
});
app.post("/auth/logout", (req, res) => {
    req.session.destroy((err) => {
        if (err) {
            console.error("Logout error:", err);
            return res.status(500).json({ success: false, error: "Could not log out" });
        }
        res.clearCookie("connect.sid"); // default express-session cookie name
        return res.redirect("/login");
    });
});
app.use((req, res) => {
    res.status(404).render('404', { title: 'Page Not Found' });
});

app.use((err, req, res, next) => {
    console.error(err);
    res.status(500).send('Something went wrong');
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});
