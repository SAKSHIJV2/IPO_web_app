import express from "express";
import bodyParser from "body-parser";
import pg from "pg";
import env from "dotenv";
import bcrypt from "bcrypt";
import passport from "passport";
import { Strategy as LocalStrategy  } from "passport-local";
import session from "express-session";
import GoogleStrategy from "passport-google-oauth2";

const app = express();
const port = 2000;
const saltRounds = 10;
env.config();

app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: true,
  })
);

app.use(express.static("public"));
app.use(express.json()); 
app.use(bodyParser.urlencoded({ extended: true }));
app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: true }));
app.use(passport.initialize());
app.use(passport.session());
app.use((req, res, next) => {
  res.locals.user = req.user; 
  next();
});

const db = new pg.Client({
  user: process.env.PG_USER,
  host: process.env.PG_HOST,
  database: process.env.PG_DATABASE,
  password: process.env.PG_PASSWORD,
  port: process.env.PG_PORT,
});
db.connect();

app.get("/", (req, res) => {
  res.render("index.ejs");
});

app.get("/signup", (req, res) => {
  res.render("signup.ejs");
});

app.get("/login",(req,res)=>{
  res.render("login.ejs");
});

app.get("/ipo", async (req, res) => {
  console.log(req.user);
  if(req.isAuthenticated()){
    try {
      const result = await db.query("SELECT * FROM ipo ORDER BY id DESC");
      res.render("user_ipo.ejs", { ipos: result.rows });
    } catch (err) {
      console.error("Error fetching IPOs:", err);
      res.render("user_ipo.ejs", { ipos: [] });
    }
  }else{
    res.redirect("/login");
  }
  
});

app.get("/admin", (req, res) => {
  res.render("admin.ejs",{ success: null, result: null });
});

app.get("/manage", async (req, res) => {
    try{
        const result = await db.query('SELECT * FROM ipo');
        res.locals.ipos = result.rows;
    }catch(err){
        console.error('Error fetching IPO data:', err);
        res.locals.ipos = [];
    }
    res.render("manage_ipo.ejs",{result: res.locals.ipos});
});

app.get("/auth/google",
  passport.authenticate("google", {
    scope: ["email", "profile"] 
  })
);

app.get("/auth/google/ipo",
  passport.authenticate("google",{
    successRedirect:"/ipo",
    failureRedirect:"/login",
  })
);

app.get("/logout", (req, res, next) => {
  req.logout((err) => {
    if (err) return next(err);
    res.redirect("/");
  });
});

app.post("/login",
  passport.authenticate("local", {
    successRedirect: "/ipo",
    failureRedirect: "/login",
  })
);

app.post("/signup", async (req, res) => {
  const { name, email, password } = req.body;

  try {
    const checkResult = await db.query("SELECT * FROM users WHERE email = $1", [email]);
    if (checkResult.rows.length > 0) {
      return res.render("signup.ejs", { error: "Email already registered" });
    }

    bcrypt.hash(password, saltRounds, async (err, hash) => {
      if (err) {
        console.error("Error hashing password:", err);
        return res.render("signup.ejs", { error: "Internal server error" });
      }

      // Use RETURNING * to get inserted user
      const result = await db.query(
        "INSERT INTO users (name, email, password) VALUES ($1, $2, $3) RETURNING *",
        [name, email, hash]
      );

      const user = result.rows[0];
      req.login(user, (err) => {
        if (err) {
          console.error("Login error after signup:", err);
          return res.redirect("/login");
        }
        console.log("Signup success, redirecting...");
        return res.redirect("/ipo");
      });
    });
  } catch (err) {
    console.log("Signup error:", err);
    res.render("signup.ejs", { error: "Something went wrong!" });
  }
});


app.post("/admin",async (req, res) => {
    const {company_name, price_band, open_date,close_date, issue_size,issue_type,
        listing_date,status} = req.body;
    
    console.log(req.body);
    try {
      const query = 'INSERT INTO ipo (company_name, price_band, open_date, close_date,issue_size,issue_type,listing_date,status) VALUES ($1, $2, $3, $4, $5,$6,$7,$8)';
      await db.query(query, [company_name, price_band, open_date, close_date, issue_size, issue_type, listing_date, status]);
      res.render('admin.ejs', { success: 'IPO added successfully!',result:null });
    } catch (error) {
        console.error('Error inserting IPO data:', error);
        res.render('admin.ejs', { success:null,result: 'Error adding IPO' });
    }
});

app.post("/delete/:id", async (req, res) => {
  const ipoId = req.params.id;
  console.log("Deleting IPO with ID:", ipoId);

  try {
    const query = 'DELETE FROM ipo WHERE id = $1';
    const result = await db.query(query, [ipoId]);

    if (result.rowCount === 0) {
      console.warn("No IPO found with that ID");
      return res.status(404).send("IPO not found");
    }

    res.redirect("/manage");
  } catch (error) {
    console.error('Error deleting IPO data:', error);
    res.status(500).send("Internal Server Error");
  }
});

passport.use(
  new LocalStrategy({ usernameField: "email" }, async (email, password, cb) => {
    try {
      const result = await db.query("SELECT * FROM users WHERE email = $1", [email]);

      if (result.rows.length === 0) {
        return cb(null, false, { message: "User not found" });
      }

      const user = result.rows[0];
      const storedHashedPassword = user.password;

      // Compare passwords
      bcrypt.compare(password, storedHashedPassword, (err, valid) => {
        if (err) {
          console.error("Error comparing password:", err);
          return cb(err);
        }
        if (valid) {
          return cb(null, user);
        } else {
          return cb(null, false, { message: "Incorrect password" });
        }
      });
    } catch (err) {
      console.error("Error in local strategy:", err);
      return cb(err);
    }
  })
);

passport.use("google",
  new GoogleStrategy({
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: "http://localhost:2000/auth/google/ipo",
    userProfileURL: "https://www.googleapis.com/oauth2/v3/userinfo",
  },async(accessToken, refreshToken, profile,cb)=>{
    
    try{
      console.log(profile);
      const result=await db.query("SELECT * FROM users WHERE email=$1;",[profile.email]);
      if(result.rows.length ===0){
        const newUser=await db.query("INSERT INTO users(email,password) VALUES($1,$2);",[profile.email,"google"]);
        return cb(null,newUser.rows[0]);
      }
      else{
        return cb(null,result.rows[0]);
      }
    }catch(err){
      cb(err);
    }
  })
);
passport.serializeUser((user, cb) => {
  cb(null, user);
});
passport.deserializeUser((user, cb) => {
  cb(null, user);
});

app.listen(port, () => {
  console.log(`Server running on http://localhost:${port}`);
});